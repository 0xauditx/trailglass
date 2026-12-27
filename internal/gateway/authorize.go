package gateway

import (
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/live"
	"github.com/0xauditx/trailglass/internal/rules"
	"github.com/0xauditx/trailglass/internal/shield"
	"github.com/0xauditx/trailglass/internal/state"
)

// NGINX auth_request accepts only 401 or 403 for a denied subrequest.
// Preserve the budget headers and body for the surrounding proxy.
type authRequestWriter struct{ http.ResponseWriter }

func (w authRequestWriter) WriteHeader(status int) {
	if status == http.StatusTooManyRequests {
		status = http.StatusForbidden
	}
	w.ResponseWriter.WriteHeader(status)
}

type pendingRequest struct {
	admission live.Admission
	facts     live.ResponseFacts
	expires   time.Time
	digest    [sha256.Size]byte
	retry     bool
}

type Server struct {
	pendingMu         sync.Mutex
	pending           *state.Cache[pendingRequest]
	admitting         int
	settling          map[state.Key]bool
	recentTerminal    *state.Cache[terminal]
	metrics           gatewayMetrics
	stop, done        chan struct{}
	closeOnce         sync.Once
	HTTP              *http.Server
	edge              *shield.Edge
	coord             *live.Coordinator
	adapter, tenant   string
	auth              bool
	credentialHeaders bool
	digest            [32]byte
}

func ValidateBind(addr string, hasToken bool) error {
	if addr == "" {
		addr = "127.0.0.1:8790"
	}
	bind, err := netip.ParseAddrPort(addr)
	if err != nil {
		return errors.New("gateway listen must be an IP address and port")
	}
	if !bind.Addr().IsLoopback() && !hasToken {
		return errors.New("off-loopback authorization requires token_file")
	}
	return nil
}

func ValidAdapter(name string) bool { return name == "" || supported(name) }

func New(addr, adapter string, token []byte, cfg shield.Config, c *live.Coordinator) (*Server, error) {
	if addr == "" {
		addr = "127.0.0.1:8790"
	}
	if adapter == "" {
		adapter = "envoy"
	}
	if err := ValidateBind(addr, len(token) > 0); err != nil {
		return nil, err
	}
	if !ValidAdapter(adapter) {
		return nil, errors.New("invalid gateway adapter")
	}
	if !c.RequestOnly() && len(token) == 0 {
		return nil, errors.New("observed mode requires token_file")
	}
	edge, err := shield.NewEdge(cfg, c)
	if err != nil {
		return nil, err
	}
	s := &Server{edge: edge, coord: c, adapter: adapter, tenant: cfg.Tenant, auth: len(token) > 0, digest: sha256.Sum256(token)}
	s.credentialHeaders = len(cfg.CredentialHeaders) > 0
	if !c.RequestOnly() {
		s.startPending()
	}
	s.HTTP = &http.Server{Addr: addr, Handler: s, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 32768}
	return s, nil
}

func (s *Server) SetRules(snap *rules.Snapshot) bool { return s.edge.SetRules(snap) }

func (s *Server) authenticated(r *http.Request, header string) bool {
	raw, ok := strings.CutPrefix(r.Header.Get(header), "Bearer ")
	if !ok || !s.auth || len(r.Header.Values(header)) != 1 {
		return false
	}
	got := sha256.Sum256([]byte(raw))
	return subtle.ConstantTimeCompare(got[:], s.digest[:]) == 1
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	observation := r.URL.Path == "/v1/observe"
	if observation && s.coord.RequestOnly() {
		s.respond(w, disabled)
		return
	}
	if s.auth || !shield.Peer(r).IsLoopback() {
		header := "Authorization"
		if len(r.Header.Values("X-Trailglass-Auth")) != 0 {
			header = "X-Trailglass-Auth"
		}
		if !s.authenticated(r, header) {
			w.Header().Set("WWW-Authenticate", "Bearer")
			if observation {
				s.respond(w, unauthorized)
			} else {
				w.WriteHeader(401)
			}
			return
		}
		r = r.Clone(r.Context())
		r.Header.Del(header)
	}
	switch {
	case r.URL.Path == "/v1/observe":
		s.observe(w, r)
	case r.URL.Path == enforce.VerifyPath:
		s.edge.Authorize(w, r, 429, false)
	case r.URL.Path == "/v1/authorize" || strings.HasPrefix(r.URL.Path, "/v1/authorize/"):
		// HTTP ext_authz preserves the original request method.
		if r.Method != "POST" && r.Method != "GET" && !strings.HasPrefix(r.URL.Path, "/v1/authorize/envoy/") {
			w.WriteHeader(405)
			return
		}
		req, status, ok := s.adapt(r)
		if !ok {
			w.WriteHeader(400)
			return
		}
		if status == http.StatusForbidden {
			w = authRequestWriter{w}
		}
		if !s.coord.RequestOnly() && !s.acquire() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		f, allowed, a := s.edge.AuthorizeAdmission(w, req, status, true)
		if !s.coord.RequestOnly() {
			s.register(f, a, allowed)
		}
		if allowed {
			w.WriteHeader(http.StatusOK)
		}
	default:
		w.WriteHeader(404)
	}
}
