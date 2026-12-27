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
	pack      *rules.Snapshot
}

type Server struct {
	pendingMu         sync.Mutex
	pending           *state.Cache[pendingRequest]
	HTTP              *http.Server
	edge              *shield.Edge
	coord             *live.Coordinator
	adapter, tenant   string
	auth              bool
	credentialHeaders bool
	digest            [32]byte
}

func New(addr, adapter string, token []byte, cfg shield.Config, c *live.Coordinator) (*Server, error) {
	if addr == "" {
		addr = "127.0.0.1:8790"
	}
	if adapter == "" {
		adapter = "envoy"
	}
	bind, err := netip.ParseAddrPort(addr)
	if err != nil || !supported(adapter) || !bind.Addr().IsLoopback() && len(token) == 0 {
		return nil, errors.New("invalid gateway bind, token or adapter")
	}
	edge, err := shield.NewEdge(cfg, c)
	if err != nil {
		return nil, err
	}
	s := &Server{edge: edge, coord: c, adapter: adapter, tenant: cfg.Tenant, auth: len(token) > 0, digest: sha256.Sum256(token)}
	s.credentialHeaders = len(cfg.CredentialHeaders) > 0
	s.pending = state.NewCache(65536, 1, func(state.Key, pendingRequest, state.Removal) {})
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
	if s.auth || r.URL.Path == "/v1/observe" || !shield.Peer(r).IsLoopback() {
		header := "Authorization"
		if len(r.Header.Values("X-Trailglass-Auth")) != 0 {
			header = "X-Trailglass-Auth"
		}
		if !s.authenticated(r, header) {
			w.Header().Set("WWW-Authenticate", "Bearer")
			w.WriteHeader(401)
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
		if f, allowed, a := s.edge.AuthorizeAdmission(w, req, status, true); allowed {
			// Retain non-enforcing admissions even without a lease so a
			// later mode switch cannot promote an in-flight observation.
			if a.HasLease() || a.Decision.RouteAllowanceID != "" || f.ExemptionID != "" || a.Mode != enforce.ModeEnforce {
				f.ReservedCost = a.ReservedCost()
				// The budget ledger accepts late settlements across one rollover.
				ttl := 2 * a.BudgetWindow()
				if ttl == 0 {
					ttl = 2 * time.Minute
				}
				s.pendingMu.Lock()
				now := time.Now()
				s.pending.Advance(now)
				s.pending.Put(state.Key{Tenant: s.tenant, ID: f.RequestID}, pendingRequest{facts: f.Response(), pack: a.Rules(), admission: a}, now.Add(ttl))
				s.pendingMu.Unlock()
			}
			w.WriteHeader(200)
		}
	default:
		w.WriteHeader(404)
	}
}
