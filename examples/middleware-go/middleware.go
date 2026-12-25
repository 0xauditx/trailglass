// Package middleware demonstrates passive marker telemetry for selected,
// authenticated HTTPS endpoints. It never makes an access decision.
package middleware

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/0xauditx/trailglass/internal/event"
	"github.com/0xauditx/trailglass/pkg/marker"
)

const (
	cookieName = "__Host-trailglass"
	purpose    = "api_flow"
	lifetime   = 15 * time.Minute
)

type Middleware struct {
	service *marker.Service
	tenant  string
	session func(context.Context) string
	queue   chan event.Event
	done    chan struct{}
	mu      sync.Mutex
	closed  bool
	dropped atomic.Uint64
	seq     atomic.Uint64
}

// New starts one worker. Session must return a tenant-scoped pseudonym from
// trusted authentication context, or "" for requests outside this tenant.
func New(service *marker.Service, tenant string, session func(context.Context) string, ingest netip.AddrPort) (*Middleware, error) {
	if service == nil || !event.ValidRef(tenant) || session == nil || !ingest.Addr().IsLoopback() || ingest.Port() == 0 {
		return nil, errors.New("invalid middleware configuration")
	}
	m := &Middleware{service: service, tenant: tenant, session: session,
		queue: make(chan event.Event, 64), done: make(chan struct{})}
	go m.run("http://" + ingest.String() + "/v1/events")
	return m, nil
}

// Close stops admission and drains queued events. Call after HTTP shutdown.
func (m *Middleware) Close() {
	m.mu.Lock()
	if !m.closed {
		m.closed = true
		close(m.queue)
	}
	m.mu.Unlock()
	<-m.done
}

// Dropped counts local failures and unacknowledged deliveries. No retries.
func (m *Middleware) Dropped() uint64 { return m.dropped.Load() }

func (m *Middleware) run(url string) {
	defer close(m.done)
	client := &http.Client{
		Timeout:       2 * time.Second,
		Transport:     &http.Transport{MaxConnsPerHost: 1, IdleConnTimeout: 30 * time.Second},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	defer client.CloseIdleConnections()
	for v := range m.queue {
		if !post(client, url, v) {
			m.dropped.Add(1)
		}
	}
}

func post(client *http.Client, url string, v event.Event) bool {
	var body bytes.Buffer
	if err := json.NewEncoder(&body).Encode(v); err != nil {
		return false
	}
	resp, err := client.Post(url, "application/x-ndjson", &body)
	if err != nil {
		return false
	}
	// Consume the small acknowledgement so the worker can reuse its connection.
	_, readErr := io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
	closeErr := resp.Body.Close()
	return readErr == nil && closeErr == nil && resp.StatusCode == http.StatusAccepted
}

func (m *Middleware) emit(kind, session string, token marker.Token, at time.Time) bool {
	v := event.Event{
		SchemaVersion: "1.0", EventID: "ev_" + rand.Text(), TenantRef: m.tenant,
		Source: "app_marker", Kind: kind, TrustLevel: "verified",
		EventTime: at, ObservedAt: at, Sequence: m.seq.Add(1),
		SessionRef: session, MarkerRef: m.service.Reference(token),
	}
	if kind == event.Issued {
		expiry := at.Add(lifetime)
		v.MarkerExpiresAt = &expiry
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.closed {
		select {
		case m.queue <- v:
			return true
		default:
		}
	}
	m.dropped.Add(1)
	return false
}

// Wrap belongs after authentication. Mount only on ordinary, non-streaming
// handlers that may issue a cookie. A bad marker never fails the request.
func (m *Middleware) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		session := m.session(r.Context())
		if !event.ValidRef(session) {
			next.ServeHTTP(w, r)
			return
		}
		if c, err := r.Cookie(cookieName); err == nil {
			now := event.Millis(time.Now())
			if token, err := m.service.Verify(c.Value, m.tenant, purpose, now); err == nil {
				m.emit(event.Observed, session, token, now)
			}
		}
		out := &response{ResponseWriter: w, m: m, session: session}
		next.ServeHTTP(out, r)
		if !out.committed {
			out.WriteHeader(http.StatusOK)
		}
	})
}

type response struct {
	http.ResponseWriter
	m         *Middleware
	session   string
	committed bool
}

func (w *response) WriteHeader(code int) {
	if w.committed {
		return
	}
	if code >= 100 && code < 200 && code != http.StatusSwitchingProtocols {
		w.ResponseWriter.WriteHeader(code)
		return
	}
	w.committed = true
	// Apply after the handler sets its own headers, before the first write.
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Add("Vary", "Cookie, Authorization")
	if code >= 200 && code < 300 {
		now := event.Millis(time.Now())
		token, err := w.m.service.Mint(w.m.tenant, purpose, lifetime, now)
		if err != nil {
			w.m.dropped.Add(1)
		} else if w.m.emit(event.Issued, w.session, token, now) {
			http.SetCookie(w, &http.Cookie{Name: cookieName, Value: token.Raw(), Path: "/",
				Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: int(lifetime.Seconds())})
		}
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *response) Write(b []byte) (int, error) {
	if !w.committed {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(b)
}
