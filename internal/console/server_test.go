package console

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/0xauditx/trailglass/internal/bench"
	"github.com/0xauditx/trailglass/internal/engine"
	"github.com/0xauditx/trailglass/internal/event"
	"github.com/0xauditx/trailglass/internal/observability"
	"github.com/0xauditx/trailglass/internal/state"
)

func TestConsole(t *testing.T) {
	m := new(observability.Metrics)
	if _, err := New("0.0.0.0:8787", m); err == nil {
		t.Fatal("remote console")
	}
	s, err := New("", m)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	get := func(path string, code int) string {
		t.Helper()
		w := httptest.NewRecorder()
		s.HTTP.Handler.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != code || w.Header().Get("X-Frame-Options") != "DENY" || w.Header().Get("X-Content-Type-Options") != "nosniff" || !strings.Contains(w.Header().Get("Content-Security-Policy"), "connect-src 'self'") {
			t.Fatal(path, w.Code)
		}
		return w.Body.String()
	}
	get("/api/export", 404)
	page := get("/", 200)
	if strings.Contains(page, "innerHTML") || strings.Contains(page, "<script src=") || !strings.Contains(page, "textContent") {
		t.Fatal("unsafe page")
	}
	get("/healthz", 200)
	get("/favicon.ico", 200)
	get("/unknown", 404)
	demo, err := bench.EnterpriseDemo(42)
	if err != nil {
		t.Fatal(err)
	}
	s.Publish(Build("DEMO / REPLAY", demo.Result, demo.Events))
	var snap Snapshot
	if json.Unmarshal([]byte(get("/api/snapshot", 200)), &snap) != nil || snap.Active != 5 || snap.Coverage != 100 || len(snap.Plans) != 1 || len(snap.Events) > 128 {
		t.Fatal("bad snapshot")
	}
	for _, format := range []string{"canonical", "nginx", "envoy_rbac", "cloudflare_waf", "webhook"} {
		if !strings.Contains(page, `<option value="`+format+`">`) {
			t.Fatal("missing review option", format)
		}
		data := get("/api/export?format="+format, 200)
		if !strings.Contains(data, "Session_B") || !strings.Contains(data, `"dry_run":true`) || format != "nginx" && !json.Valid([]byte(data)) {
			t.Fatal(format)
		}
	}
	get("/api/export?format=invalid", 400)
	for range 32 {
		if ch := s.hub.subscribe(); ch == nil || cap(ch) != 64 {
			t.Fatal("subscription")
		}
	}
	get("/api/events", 503)
	if !strings.Contains(get("/metrics", 200), "active_sse_clients 32") {
		t.Fatal("metric")
	}
	for range 65 {
		s.hub.notify()
	}
	if len(s.hub.clients) != 0 {
		t.Fatal("slow clients")
	}
	s.Close()
	get("/api/events", 503)
}

func TestWindow(t *testing.T) {
	var w LiveWindow
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for i := 0; i <= WindowLimit; i++ {
		id := "kept"
		if i == 0 {
			id = "gone"
		}
		w.Add(event.Event{SessionRef: id, ObservedAt: at, Sequence: uint64(i)})
	}
	snap, err := w.Snapshot(engine.Snapshot{Watermark: at, Counters: state.Counters{EventsProcessed: WindowLimit + 1}}, time.Hour)
	if err != nil || !snap.Truncated || snap.Reports[0].ObservedSessions != 1 || len(snap.Events) != 6 || snap.Events[5].Sequence != WindowLimit {
		t.Fatal("window", err)
	}
	snap, err = w.Snapshot(engine.Snapshot{Watermark: at.Add(2 * time.Hour)}, time.Hour)
	if err != nil || snap.Reports[0].ObservedSessions != 0 {
		t.Fatal("expiry")
	}
}
