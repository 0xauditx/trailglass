package middleware

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/0xauditx/trailglass/internal/config"
	"github.com/0xauditx/trailglass/internal/engine"
	"github.com/0xauditx/trailglass/internal/event"
	"github.com/0xauditx/trailglass/internal/evidence"
	"github.com/0xauditx/trailglass/internal/ingest"
	"github.com/0xauditx/trailglass/internal/observability"
	"github.com/0xauditx/trailglass/pkg/marker"
)

type identity struct{}

func setup(t *testing.T, handler http.Handler) *Middleware {
	t.Helper()
	s, err := marker.New(marker.Config{ActiveKeyID: "test", SigningKeys: map[string][]byte{"test": bytes.Repeat([]byte{1}, 32)}, ReferenceKey: bytes.Repeat([]byte{2}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	m, err := New(s, "lab", func(ctx context.Context) string {
		id, _ := ctx.Value(identity{}).(string)
		return id
	}, netip.MustParseAddrPort(server.Listener.Addr().String()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.Close)
	return m
}

func request(session string, c *http.Cookie) *http.Request {
	ctx := context.WithValue(context.Background(), identity{}, session)
	r := httptest.NewRequestWithContext(ctx, "GET", "https://example.org/private?value=hidden", nil)
	r.Header.Set("Authorization", "Bearer never-copy")
	r.AddCookie(&http.Cookie{Name: "app", Value: "never-forward"})
	if c != nil {
		r.AddCookie(c)
	}
	return r
}

func TestRoundTrip(t *testing.T) {
	api, err := ingest.NewServer("", nil, 8, event.MaxBytes, new(observability.Metrics))
	if err != nil {
		t.Fatal(err)
	}
	defer api.Stop()
	var wire bytes.Buffer
	m := setup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" {
			t.Error("request credentials forwarded")
		}
		r.Body = http.MaxBytesReader(w, r.Body, event.MaxBytes)
		r.Body = io.NopCloser(io.TeeReader(r.Body, &wire))
		api.HTTP.Handler.ServeHTTP(w, r)
	}))
	h := m.Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Cache-Control", "public")
		w.Header().Set("Vary", "Accept-Encoding")
		_, _ = io.WriteString(w, "ok")
	}))
	var c *http.Cookie
	var raw []string
	for _, id := range []string{"first", "second"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, request(id, c))
		res := rec.Result()
		res.Body.Close()
		if res.StatusCode != 200 || rec.Body.String() != "ok" || res.Header.Get("Cache-Control") != "private, no-store" ||
			!slices.Equal(res.Header.Values("Vary"), []string{"Accept-Encoding", "Cookie, Authorization"}) || len(res.Cookies()) != 1 {
			t.Fatal("unsafe or missing response headers")
		}
		c = res.Cookies()[0]
		if c.Name != cookieName || !c.Secure || !c.HttpOnly || c.Domain != "" || c.Path != "/" || c.SameSite != http.SameSiteStrictMode || c.MaxAge != 900 {
			t.Fatal("unsafe cookie")
		}
		raw = append(raw, c.Value)
	}
	m.Close()
	api.Stop()
	if m.Dropped() != 0 || bytes.Count(wire.Bytes(), []byte("\n")) != 3 {
		t.Fatal("expected three delivered records")
	}
	for _, secret := range append(raw, "tg1.", "never-forward", "never-copy", "value=hidden", "Authorization", "Cookie:") {
		if bytes.Contains(wire.Bytes(), []byte(secret)) {
			t.Fatal("sensitive material in NDJSON")
		}
	}
	e, err := engine.New(config.Default())
	if err != nil {
		t.Fatal(err)
	}
	var kinds []string
	for batch := range api.Batches() {
		for _, v := range batch {
			kinds = append(kinds, v.Kind)
			if err := e.Process(v); err != nil {
				t.Fatal(err)
			}
		}
	}
	if !slices.Equal(kinds, []string{event.Issued, event.Observed, event.Issued}) {
		t.Fatal(kinds)
	}
	e.AdvanceClock(e.Snapshot().Watermark.Add(time.Minute))
	snap := e.Snapshot()
	if len(snap.Plans) != 0 || len(snap.Edges) != 2 || snap.Edges[1].State != evidence.Complete ||
		snap.Edges[1].FromSessionRef != "first" || snap.Edges[1].ToSessionRef != "second" {
		t.Fatal("expected completed information flow without a plan")
	}
}

func TestEligibilityAndBadCookie(t *testing.T) {
	m := setup(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(429) }))
	for _, tc := range []struct {
		session string
		status  int
		issued  bool
	}{{"", 200, false}, {"known", 403, false}, {"known", 204, true}, {"known", 0, true}} {
		rec := httptest.NewRecorder()
		m.Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if tc.status != 0 {
				w.WriteHeader(tc.status)
			}
		})).ServeHTTP(rec, request(tc.session, &http.Cookie{Name: cookieName, Value: "invalid"}))
		if (rec.Header().Get("Set-Cookie") != "") != tc.issued {
			t.Fatal("wrong eligibility")
		}
		if tc.session != "" && (rec.Header().Get("Cache-Control") != "private, no-store" || rec.Header().Get("Vary") != "Cookie, Authorization") {
			t.Fatal("missing cache controls")
		}
	}
	m.Close()
	if m.Dropped() != 2 {
		t.Fatal("expected only two failed issues and no invalid observations")
	}
}

func TestBoundedDelivery(t *testing.T) {
	release := make(chan struct{})
	m := setup(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		select {
		case <-release:
			w.WriteHeader(202)
		case <-time.After(3 * time.Second):
			t.Error("worker blocked response path")
		}
	}))
	h := m.Wrap(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	var wg sync.WaitGroup
	for range cap(m.queue) + 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			h.ServeHTTP(httptest.NewRecorder(), request("known", nil))
		}()
	}
	wg.Wait()
	close(release)
	m.Close()
	if m.Dropped() < 7 {
		t.Fatal("expected bounded queue drops")
	}
}
