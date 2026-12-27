package middleware

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/0xauditx/trailglass/internal/inspect"
)

// Gateway authorizes inline and sends summaries to the same loopback instance.
// Set observation_mode to "observed" and configure the gateway to trust the loopback peer. Use server read/write
// timeouts and route the PoW verification endpoint separately.
type Gateway struct {
	base, auth string
	client     *http.Client
	queue      chan observation
	done       chan struct{}
	mu         sync.Mutex
	closed     bool
	dropped    atomic.Uint64
	failures   [len(failureNames)]atomic.Uint64
}

type failure int

const (
	delivered failure = iota
	queueFull
	transport
	invalidReport
	unauthorized
	unmatchedOrDisabled
	conflicting
	expired
	unavailable
	unexpected
)

var failureNames = [...]string{"", "queue", "transport", "invalid", "unauthorized", "unmatched_or_disabled", "conflict", "expired", "unavailable", "unexpected"}

// Failures groups delivery failures without recording bodies or identifiers.
// A 503 can be retried with the same measurements on the original instance.
func (g *Gateway) Failures() map[string]uint64 {
	counts := make(map[string]uint64)
	for i, name := range failureNames {
		if name != "" {
			counts[name] = g.failures[i].Load()
		}
	}
	return counts
}

func (g *Gateway) drop(reason failure) {
	g.failures[reason].Add(1)
	g.dropped.Add(1)
}

type observation struct {
	RequestID   string  `json:"request_id"`
	Session     string  `json:"session_ref,omitempty"`
	Credential  string  `json:"credential_ref,omitempty"`
	Fingerprint string  `json:"fingerprint_ref,omitempty"`
	Status      int     `json:"status"`
	Records     int     `json:"record_count"`
	Bytes       int64   `json:"bytes_observed"`
	Hits        int     `json:"sensitive_key_hits"`
	Density     float64 `json:"sensitive_field_density"`
	Truncated   bool    `json:"truncated"`
	Skipped     string  `json:"skipped_reason"`
}

// NewGateway starts a single bounded delivery worker. No retries or redirects.
func NewGateway(addr netip.AddrPort, token string) (*Gateway, error) {
	if !addr.Addr().IsLoopback() || addr.Port() == 0 || token == "" {
		return nil, errors.New("invalid gateway configuration")
	}
	g := &Gateway{
		base: "http://" + addr.String(), auth: "Bearer " + token,
		client: &http.Client{
			Timeout:       time.Second,
			Transport:     &http.Transport{MaxConnsPerHost: 32, IdleConnTimeout: 30 * time.Second},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		queue: make(chan observation, 64), done: make(chan struct{}),
	}
	go g.run()
	return g, nil
}

// Close drains accepted summaries after HTTP shutdown.
func (g *Gateway) Close() {
	g.mu.Lock()
	if !g.closed {
		g.closed = true
		close(g.queue)
	}
	g.mu.Unlock()
	<-g.done
}

func (g *Gateway) Dropped() uint64 { return g.dropped.Load() }

func (g *Gateway) enqueue(v observation) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.closed {
		select {
		case g.queue <- v:
			return
		default:
		}
	}
	g.drop(queueFull)
}

func (g *Gateway) run() {
	defer close(g.done)
	defer g.client.CloseIdleConnections()
	for v := range g.queue {
		if result := g.observe(v); result != delivered {
			g.drop(result)
		}
	}
}

func (g *Gateway) observe(v observation) failure {
	body, err := json.Marshal(v)
	if err != nil {
		return invalidReport
	}
	req, err := http.NewRequest(http.MethodPost, g.base+"/v1/observe", bytes.NewReader(body))
	if err != nil {
		return invalidReport
	}
	req.Header.Set("X-Trailglass-Auth", g.auth)
	req.Header.Set("Content-Type", "application/json")
	resp, err := g.client.Do(req)
	if err != nil {
		return transport
	}
	_, readErr := io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
	closeErr := resp.Body.Close()
	if readErr != nil || closeErr != nil {
		return transport
	}
	switch resp.StatusCode {
	case 202:
		return delivered
	case 400:
		return invalidReport
	case 401:
		return unauthorized
	case 404:
		return unmatchedOrDisabled
	case 409:
		return conflicting
	case 410:
		return expired
	case 503:
		return unavailable
	default:
		return unexpected
	}
}

type replayBody struct {
	io.Reader
	io.Closer
}

func (g *Gateway) authorize(r *http.Request) (*http.Response, error) {
	var prefix []byte
	if r.Method == http.MethodPost && r.Body != nil && r.Body != http.NoBody {
		// One lookahead byte signals truncation to the MCP inspector.
		var err error
		prefix, err = io.ReadAll(io.LimitReader(r.Body, (16<<10)+1))
		if err != nil {
			return nil, err
		}
		r.Body = replayBody{io.MultiReader(bytes.NewReader(prefix), r.Body), r.Body}
	}
	req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, g.base+"/v1/authorize", bytes.NewReader(prefix))
	if err != nil {
		return nil, err
	}
	for _, name := range []string{"Accept", "Authorization", "Cookie", "X-Api-Key", "User-Agent", "Content-Type", "Content-Encoding", "Mcp-Protocol-Version", "Mcp-Session-Id"} {
		req.Header[name] = r.Header.Values(name)
	}
	req.Header.Set("X-Trailglass-Auth", g.auth)
	req.Header.Set("X-Trailglass-Adapter", "envoy")
	req.Header.Set("X-Forwarded-Method", r.Method)
	req.Header.Set("X-Forwarded-Uri", r.URL.RequestURI())
	if peer, err := netip.ParseAddrPort(r.RemoteAddr); err == nil {
		req.Header.Set("X-Forwarded-For", peer.Addr().String())
	}
	if r.TLS != nil {
		req.Header.Set("X-Forwarded-Proto", "https")
	}
	return g.client.Do(req)
}

// Wrap uses the built-in inspection keys. Only the opaque correlation headers
// from the authenticated response can enter a report.
func (g *Gateway) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		resp, err := g.authorize(r)
		if err != nil {
			http.Error(w, "authorization unavailable", http.StatusBadGateway)
			return
		}
		if resp.StatusCode != http.StatusOK {
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusForbidden && resp.StatusCode != http.StatusTooManyRequests {
				http.Error(w, "authorization unavailable", http.StatusBadGateway)
				return
			}
			for _, name := range []string{
				"Content-Type", "Cache-Control", "X-Content-Type-Options", "Content-Security-Policy", "X-Frame-Options",
				"X-Trailglass-Challenge", "X-Trailglass-Action", "Retry-After", "X-Trailglass-Budget-Scope", "X-Trailglass-Budget-Unit",
			} {
				if value := resp.Header.Get(name); value != "" {
					w.Header().Set(name, value)
				}
			}
			w.WriteHeader(resp.StatusCode)
			if _, err := io.Copy(w, resp.Body); err != nil {
				panic(http.ErrAbortHandler)
			}
			return
		}
		h := resp.Header
		v := observation{
			RequestID:   h.Get("X-Trailglass-Request"),
			Session:     h.Get("X-Trailglass-Session"),
			Credential:  h.Get("X-Trailglass-Credential"),
			Fingerprint: h.Get("X-Trailglass-Fingerprint"),
		}
		if err := resp.Body.Close(); err != nil || v.RequestID == "" || v.Session == "" && v.Credential == "" && v.Fingerprint == "" {
			http.Error(w, "invalid authorization response", http.StatusBadGateway)
			return
		}
		for _, name := range []string{"X-Trailglass-Auth", "X-Trailglass-Request", "X-Trailglass-Session", "X-Trailglass-Credential", "X-Trailglass-Fingerprint"} {
			r.Header.Del(name)
		}
		out := &meter{ResponseWriter: w, request: r, report: v}
		defer func() {
			out.finish()
			g.enqueue(out.report)
		}()
		next.ServeHTTP(out, r)
		out.complete = true
	})
}

// Feed only successfully written bytes through WrapBody. The reader is reset
// for each write. EOF is presented once, at the end of the handler.
type meter struct {
	http.ResponseWriter
	request          *http.Request
	report           observation
	chunk            bytes.Reader
	body             io.ReadCloser
	complete, failed bool
}

func (m *meter) Unwrap() http.ResponseWriter { return m.ResponseWriter }

func (m *meter) WriteHeader(code int) {
	if m.report.Status != 0 {
		return
	}
	if code >= 200 || code == http.StatusSwitchingProtocols {
		m.report.Status = code
		resp := &http.Response{StatusCode: code, Request: m.request, Header: m.Header(), Body: io.NopCloser(&m.chunk)}
		inspect.WrapBody(resp, inspect.Options{}, func(s inspect.Summary) {
			m.report.Bytes, m.report.Records = s.BytesObserved, s.RecordCount
			m.report.Hits, m.report.Density = s.SensitiveKeyHits, s.SensitiveFieldDensity
			m.report.Truncated, m.report.Skipped = s.Truncated, s.SkippedReason
		})
		m.body = resp.Body
	}
	m.ResponseWriter.WriteHeader(code)
}

func (m *meter) Write(p []byte) (int, error) {
	if m.report.Status == 0 {
		m.WriteHeader(http.StatusOK)
	}
	n, err := m.ResponseWriter.Write(p)
	if err != nil {
		m.failed = true
	}
	if n > 0 {
		m.chunk.Reset(p[:n])
		_, readErr := io.CopyN(io.Discard, m.body, int64(n))
		m.chunk.Reset(nil)
		if readErr != nil {
			return n, readErr
		}
	}
	return n, err
}

func (m *meter) FlushError() error {
	if m.report.Status == 0 {
		m.WriteHeader(http.StatusOK)
	}
	err := http.NewResponseController(m.ResponseWriter).Flush()
	if err != nil {
		m.failed = true
	}
	return err
}

func (m *meter) Flush() { _ = m.FlushError() }

func (m *meter) finish() {
	if m.body == nil {
		m.report.Status = http.StatusOK
		if !m.complete {
			m.report.Status = http.StatusInternalServerError
		}
		m.report.Skipped = "no_body"
		if m.request.Method == http.MethodHead {
			m.report.Skipped = "head"
		}
		return
	}
	if m.complete && !m.failed {
		// The in-memory reader has no bytes left. Present EOF for a
		// complete stream, or close early to mark interrupted prefixes.
		_, _ = m.body.Read(nil)
	}
	_ = m.body.Close()
	if m.complete && !m.failed && m.report.Bytes == 0 && m.report.Skipped != "head" && m.report.Skipped != "upgrade" {
		m.report.Skipped, m.report.Truncated = "no_body", false
	}
}
