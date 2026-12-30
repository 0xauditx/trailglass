// Package shield provides an inline HTTP reverse proxy and shared ingress
// handling for trusted external authorization adapters.
package shield

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"net/http"
	"net/netip"
	"path"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/0xauditx/trailglass/internal/config"
	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/event"
	"github.com/0xauditx/trailglass/internal/fingerprint"
	"github.com/0xauditx/trailglass/internal/ingest"
	"github.com/0xauditx/trailglass/internal/inspect"
	"github.com/0xauditx/trailglass/internal/live"
	"github.com/0xauditx/trailglass/internal/remediate"
	"github.com/0xauditx/trailglass/internal/rules"
	"github.com/0xauditx/trailglass/internal/store"
)

type Config struct {
	UpstreamCAFile                     string
	UpstreamTLSCert                    string
	UpstreamTLSKey                     string
	PreserveHost                       bool
	DisableAcceptEncodingNormalization bool
	Keys                               *store.KeySet
	Nonces                             enforce.NonceConsumer
	Rules                              *rules.Snapshot
	EnableSimulatedWrites              bool
	IPResolver                         *remediate.IPResolver
	InspectLimiter                     *inspect.Limiter
	GraphQLPaths                       []string
	MCPPaths                           []string
	MCPErrorFormat                     string
	Tenant                             string
	NetworkKey                         []byte
	CredentialHeaders                  []string `json:"credential_headers,omitzero"`
	SessionCookie                      string
	SessionHeader                      string
	ActorHeader                        string
	WorkloadHeader                     string
	TrustedProxies                     []netip.Prefix
	Templates, DecoyPaths              []string
	Difficulty                         int
}

func (cfg *Config) requestOptions() inspect.RequestOptions {
	return inspect.RequestOptions{GraphQLPaths: cfg.GraphQLPaths, MCPPaths: cfg.MCPPaths, Limiter: cfg.InspectLimiter}
}

type edgeRules struct {
	snapshot *rules.Snapshot
	decoy    *enforce.Decoy
}
type Edge struct {
	cfg           Config
	coord         *live.Coordinator
	active        atomic.Pointer[edgeRules]
	signing       map[string][]byte
	signingID     string
	reference     []byte
	credentialKey []byte
	pow           *enforce.PoW
}

func NewEdge(cfg Config, c *live.Coordinator) (*Edge, error) {
	if c == nil || !event.ValidRef(cfg.Tenant) {
		return nil, errors.New("invalid edge configuration")
	}
	keys := cfg.Keys
	if keys == nil {
		k := store.EphemeralKeys()
		keys = &k
	}
	if len(cfg.NetworkKey) == 0 {
		cfg.NetworkKey = keys.NetworkKey
	}
	if len(cfg.NetworkKey) < 32 {
		return nil, errors.New("short network key")
	}
	headers, err := config.NormalizeCredentialHeaders(cfg.CredentialHeaders)
	if err != nil {
		return nil, errors.New("invalid credential header")
	}
	cfg.CredentialHeaders = slices.Clone(headers)
	cfg.NetworkKey = slices.Clone(cfg.NetworkKey)
	cfg.TrustedProxies = slices.Clone(cfg.TrustedProxies)
	cfg.Templates = slices.Clone(cfg.Templates)
	cfg.GraphQLPaths = slices.Clone(cfg.GraphQLPaths)
	cfg.MCPPaths = slices.Clone(cfg.MCPPaths)
	cfg.DecoyPaths = slices.Clone(cfg.DecoyPaths)
	for _, name := range []string{cfg.SessionHeader, cfg.ActorHeader, cfg.WorkloadHeader} {
		for _, header := range cfg.CredentialHeaders {
			if strings.EqualFold(header, name) {
				return nil, errors.New("credential header conflicts with trusted identity")
			}
		}
		lower := strings.ToLower(name)
		if strings.HasPrefix(lower, "x-trailglass-") || lower == "authorization" || lower == "cookie" || lower == "x-api-key" || lower == "proxy-authorization" || name != "" && len(cfg.TrustedProxies) == 0 {
			return nil, errors.New("invalid trusted identity configuration")
		}
	}
	p, err := enforce.NewPoWWithStore(keys.PoWKey, keys.PreviousPoWKeys, cfg.Difficulty, cfg.Nonces)
	if err != nil {
		return nil, err
	}
	signing := make(map[string][]byte)
	for id, k := range keys.PreviousHoneySignKeys {
		signing[id] = slices.Clone(k)
	}
	signing[keys.ActiveKeyID] = slices.Clone(keys.HoneySignKey)
	cfg.Keys = nil
	e := &Edge{cfg: cfg, coord: c, pow: p, signing: signing, signingID: keys.ActiveKeyID, reference: slices.Clone(keys.HoneyRefKey)}
	if len(cfg.CredentialHeaders) > 0 {
		derive := hmac.New(sha256.New, cfg.NetworkKey)
		derive.Write([]byte("credential-key-v1:" + cfg.Tenant))
		e.credentialKey = derive.Sum(nil)
	}
	snap := cfg.Rules
	if snap == nil {
		snap = c.Rules()
	}
	if !e.install(snap, cfg.Rules != nil) {
		return nil, errors.New("invalid edge rules or keys")
	}
	return e, nil
}

// DecoyRoutes returns the same active routes used by the edge and preflight.
func (cfg Config) DecoyRoutes(s *rules.Snapshot, declarative bool) []enforce.DecoyRoute {
	var routes []enforce.DecoyRoute
	for _, r := range s.Decoys(cfg.EnableSimulatedWrites) {
		if r.SimulatedWrite || cfg.DecoyPaths == nil && declarative || slices.Contains(cfg.DecoyPaths, r.Path) {
			routes = append(routes, r)
		}
	}
	for _, p := range cfg.DecoyPaths {
		routes = append(routes, enforce.DecoyRoute{Path: p})
	}
	return routes
}

// Publish the matcher and profiles together. A request retains its original
// route through authorization, even when an operator reloads mid-request.
func (e *Edge) SetRules(s *rules.Snapshot) bool {
	return e.install(s, true)
}

func (e *Edge) install(s *rules.Snapshot, declarative bool) bool {
	if s == nil || s.Hash() == "" {
		return false
	}
	routes := e.cfg.DecoyRoutes(s, declarative)
	d, err := enforce.NewDecoyWithRules(e.signingID, e.signing, e.reference, routes)
	if err != nil {
		return false
	}
	e.active.Store(&edgeRules{s, d})
	return true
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
	if name == "" || strings.EqualFold(name, "Mcp-Session-Id") || len(h.Values(name)) != 1 {
		return ""
	}
	v := h.Get(name)
	if !event.ValidRef(v) {
		return ""
	}
	return strings.Clone(v)
}

// Use slices of the existing HTTP header only for the duration of hashing.
// Never retain the request or put its credential in an identity field.
func (e *Edge) credentialRef(h http.Header) string {
	for _, name := range e.cfg.CredentialHeaders {
		if strings.EqualFold(name, "Mcp-Session-Id") {
			continue
		}
		for _, value := range h.Values(name) {
			value = strings.TrimSpace(value)
			if strings.EqualFold(name, "Authorization") {
				scheme := value
				if i := strings.IndexAny(value, " \t"); i >= 0 {
					scheme = value[:i]
				}
				if strings.EqualFold(scheme, "Bearer") || strings.EqualFold(scheme, "ApiKey") || strings.EqualFold(scheme, "Token") {
					value = strings.TrimSpace(value[len(scheme):])
				}
			}
			if value == "" {
				continue
			}
			mac := hmac.New(sha256.New, e.credentialKey)
			mac.Write([]byte("credential-scope-v1:"))
			var buf [sha256.BlockSize]byte
			for len(value) > 0 {
				n := copy(buf[:], value)
				mac.Write(buf[:n])
				value = value[n:]
			}
			clear(buf[:])
			return "cred_" + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
		}
	}
	return ""
}

// Transport sessions are untrusted and never qualify as a policy target.
func (e *Edge) mcpSessionRef(h http.Header) string {
	values := h.Values("Mcp-Session-Id")
	if len(values) != 1 {
		return ""
	}
	value := strings.TrimSpace(values[0])
	if value == "" {
		return ""
	}
	mac := hmac.New(sha256.New, e.cfg.NetworkKey)
	mac.Write([]byte("mcp-session-v1:" + e.cfg.Tenant + "\x00"))
	mac.Write([]byte(value))
	return "mcp_" + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (e *Edge) secureOrigin(r *http.Request) bool {
	return e.Trusted(Peer(r)) && len(r.Header.Values("X-Forwarded-Proto")) == 1 && strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

func (e *Edge) Facts(r *http.Request) live.RequestFacts {
	f, _, _ := e.facts(r, e.active.Load())
	return f
}

func (e *Edge) facts(r *http.Request, pack *edgeRules) (live.RequestFacts, enforce.DecoyRoute, inspect.RequestSignals) {
	cfg := e.cfg
	clientIP := e.ClientIP(r)
	g := ingest.Gateway{Tenant: cfg.Tenant, Key: cfg.NetworkKey}
	f := live.RequestFacts{
		Tenant: cfg.Tenant, RequestID: rand.Text(), ObservedAt: time.Now().UTC(),
		Method: r.Method, RawPath: r.URL.Path, JA4: JA4(r),
		BrowserNavigation: enforce.PrefersHTML(r),
		CredentialRef:     e.credentialRef(r.Header),
		MCPSessionRef:     e.mcpSessionRef(r.Header),
		UAClass:           fingerprint.ClassifyUA(r.UserAgent()),
		NetworkRef:        g.NetworkRef(clientIP), IsChallengeEligible: true,
	}
	if cfg.IPResolver != nil && clientIP.IsValid() {
		cfg.IPResolver.Observe(cfg.Tenant, f.NetworkRef, clientIP, 30*time.Minute)
	}
	clean := path.Clean(f.RawPath)
	digest := sha256.Sum256([]byte(clean))
	f.PathHash = binary.BigEndian.Uint64(digest[:])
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
	f.ExemptionID, f.ExemptDetectors = pack.snapshot.MatchExemption(clientIP, r.Method, r.URL.Path, f.WorkloadClass, f.ObservedAt)
	f.HeaderMismatch, _ = fingerprint.HeaderMismatch(f.JA4, r.UserAgent(), r)
	signals := fingerprint.MatchSignals(f.JA4, r.UserAgent(), r, pack.snapshot.Profiles())
	f.ToolFamily, f.ScannerDetected = signals.ToolFamily, signals.ScannerDetected
	f.ProxyMITMSuspected, f.MatchedProfiles = signals.ProxyMITMSuspected, signals.MatchedProfileIDs
	f.HeaderMismatch = f.HeaderMismatch || signals.StackMismatch
	f.GraphQLRoute = slices.Contains(cfg.GraphQLPaths, r.URL.Path)
	hints := inspect.InspectRequestWithOptions(r, cfg.requestOptions(), func(name string) (bool, bool) {
		return e.coord.MatchMCPOverflow(&f, name)
	})
	f.SetRequestSignals(hints)
	f.HoneyKeyRef, f.HoneyKeyValid = pack.decoy.Verify(r, cfg.Tenant)
	var route enforce.DecoyRoute
	f.IsDecoyRoute, f.IsSimulatedWrite, route = pack.decoy.Match(r.Method, clean)
	f.PoWPassed = e.pow.Passed(r, f.Tenant, f.ScopeKey(), e.secureOrigin(r))
	return f, route, hints
}
