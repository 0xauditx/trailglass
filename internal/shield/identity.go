// Package shield provides an inline HTTP reverse proxy and shared ingress
// handling for trusted external authorization adapters.
package shield

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"net/netip"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/event"
	"github.com/0xauditx/trailglass/internal/fingerprint"
	"github.com/0xauditx/trailglass/internal/ingest"
	"github.com/0xauditx/trailglass/internal/live"
)

type Config struct {
	Tenant                string
	NetworkKey            []byte
	SessionCookie         string
	SessionHeader         string
	ActorHeader           string
	WorkloadHeader        string
	TrustedProxies        []netip.Prefix
	Templates, DecoyPaths []string
	Difficulty            int
}

type Edge struct {
	cfg   Config
	coord *live.Coordinator
	decoy *enforce.Decoy
	pow   *enforce.PoW
}

func randomKey() []byte {
	k := make([]byte, 32)
	rand.Read(k)
	return k
}

func NewEdge(cfg Config, c *live.Coordinator) (*Edge, error) {
	if c == nil || !event.ValidRef(cfg.Tenant) {
		return nil, errors.New("invalid edge configuration")
	}
	if len(cfg.NetworkKey) == 0 {
		cfg.NetworkKey = randomKey()
	}
	if len(cfg.NetworkKey) < 32 {
		return nil, errors.New("short network key")
	}
	cfg.NetworkKey = slices.Clone(cfg.NetworkKey)
	cfg.TrustedProxies = slices.Clone(cfg.TrustedProxies)
	cfg.Templates = slices.Clone(cfg.Templates)
	for _, name := range []string{cfg.SessionHeader, cfg.ActorHeader, cfg.WorkloadHeader} {
		lower := strings.ToLower(name)
		if strings.HasPrefix(lower, "x-trailglass-") || lower == "authorization" || lower == "cookie" || lower == "x-api-key" || lower == "proxy-authorization" || name != "" && len(cfg.TrustedProxies) == 0 {
			return nil, errors.New("invalid trusted identity configuration")
		}
	}
	d, err := enforce.NewDecoy(cfg.DecoyPaths, randomKey(), randomKey())
	if err != nil {
		return nil, err
	}
	p, err := enforce.NewPoW(randomKey(), cfg.Difficulty)
	if err != nil {
		return nil, err
	}
	return &Edge{cfg, c, d, p}, nil
}

func Peer(r *http.Request) netip.Addr {
	a, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}
	}
	return a.Addr().Unmap()
}

func (e *Edge) Trusted(ip netip.Addr) bool {
	for _, prefix := range e.cfg.TrustedProxies {
		if prefix.Contains(ip) {
			return true
		}
	}
	return false
}

func (e *Edge) ClientIP(r *http.Request) netip.Addr {
	ip := Peer(r)
	if !e.Trusted(ip) {
		return ip
	}
	// Walk from the known peer toward the client. Never trust a prepended
	// address beyond the first untrusted hop.
	chain := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(chain) - 1; i >= 0 && e.Trusted(ip); i-- {
		next, err := netip.ParseAddr(strings.TrimSpace(chain[i]))
		if err != nil {
			break
		}
		ip = next.Unmap()
	}
	return ip
}

func trustedRef(h http.Header, name string) string {
	if name == "" || len(h.Values(name)) != 1 {
		return ""
	}
	v := h.Get(name)
	if !event.ValidRef(v) {
		return ""
	}
	return strings.Clone(v)
}

func (e *Edge) secureOrigin(r *http.Request) bool {
	return e.Trusted(Peer(r)) && len(r.Header.Values("X-Forwarded-Proto")) == 1 && strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

func (e *Edge) Facts(r *http.Request) live.RequestFacts {
	cfg := e.cfg
	g := ingest.Gateway{Tenant: cfg.Tenant, Key: cfg.NetworkKey}
	f := live.RequestFacts{
		Tenant: cfg.Tenant, RequestID: rand.Text(), ObservedAt: time.Now().UTC(),
		Method: r.Method, RawPath: r.URL.Path, JA4: JA4(r),
		UAClass:    fingerprint.ClassifyUA(r.UserAgent()),
		NetworkRef: g.NetworkRef(e.ClientIP(r)), IsChallengeEligible: true,
	}
	f.RouteGroup = ingest.Route(r.URL.EscapedPath(), r.Method)
	f.RouteTemplate, f.ObjectID = live.NormalizePathTemplate(f.RawPath, cfg.Templates...)
	if e.Trusted(Peer(r)) {
		f.SessionRef = trustedRef(r.Header, cfg.SessionHeader)
		f.ActorRef = trustedRef(r.Header, cfg.ActorHeader)
		f.WorkloadClass = trustedRef(r.Header, cfg.WorkloadHeader)
	}
	if f.SessionRef == "" && cfg.SessionCookie != "" {
		if cookie, err := r.Cookie(cfg.SessionCookie); err == nil && cookie.Value != "" {
			mac := hmac.New(sha256.New, cfg.NetworkKey)
			mac.Write([]byte("session\x00" + cfg.Tenant + "\x00" + cookie.Value))
			f.SessionRef = "ses_" + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
		}
	}
	f.HeaderMismatch, _ = fingerprint.HeaderMismatch(f.JA4, r.UserAgent(), r)
	f.HoneyKeyRef, f.HoneyKeyValid = e.decoy.Verify(r, cfg.Tenant)
	f.IsDecoyRoute = e.decoy.Registered(path.Clean(f.RawPath))
	f.PoWPassed = e.pow.Passed(r, f.Tenant, f.ScopeKey(), e.secureOrigin(r))
	return f
}
