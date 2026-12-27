package middleware

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/gateway"
	"github.com/0xauditx/trailglass/internal/live"
	"github.com/0xauditx/trailglass/internal/shield"
	"github.com/0xauditx/trailglass/internal/store"
)

func TestInlineGatewayD10(t *testing.T) {
	db := store.NewMemory(32)
	defer db.Close()
	c, err := live.New(live.Options{Mode: enforce.ModeEnforce, Budgets: db, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	cfg := shield.Config{Tenant: "local", TrustedProxies: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}, CredentialHeaders: []string{"default"}, SessionCookie: "sid"}
	gate, err := gateway.New("", "envoy", []byte("fixture"), cfg, c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(gate.Close)
	observed := make(chan observation, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/observe" {
			gate.ServeHTTP(w, r)
			return
		}
		var wire bytes.Buffer
		r.Body = io.NopCloser(io.TeeReader(r.Body, &wire))
		gate.ServeHTTP(w, r)
		var v observation
		if err := json.Unmarshal(wire.Bytes(), &v); err != nil || strings.Contains(wire.String(), "private") {
			t.Error("invalid or unsafe telemetry", err)
		}
		observed <- v
	}))
	defer server.Close()
	g, err := NewGateway(netip.MustParseAddrPort(server.Listener.Addr().String()), "fixture")
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	body := `[{"email":"private"},` + strings.Repeat("{},", 498) + "{}]"
	post := strings.Repeat(" ", 17000) + "{}"
	calls := 0
	handler := g.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Header.Get("X-Trailglass-Request") != "" {
			t.Fatal("untrusted metadata reached application")
		}
		got, err := io.ReadAll(r.Body)
		if err != nil || string(got) != post {
			t.Fatal("lost request body", err)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, body[:7])
		if err := http.NewResponseController(w).Flush(); err != nil {
			t.Fatal(err)
		}
		_, _ = io.WriteString(w, body[7:])
	}))
	for _, id := range []string{"session", "credential", "fingerprint"} {
		for _, status := range []int{200, 403} {
			r := httptest.NewRequest("POST", "/api/export", strings.NewReader(post))
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("X-Trailglass-Request", "spoof")
			switch id {
			case "session":
				r.AddCookie(&http.Cookie{Name: "sid", Value: "private"})
			case "credential":
				r.Header.Set("Authorization", "Bearer private")
			}
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			if w.Code != status {
				t.Fatalf("%s: got %d, want %d", id, w.Code, status)
			}
			for _, name := range []string{"Request", "Session", "Credential", "Fingerprint", "Auth"} {
				if w.Header().Get("X-Trailglass-"+name) != "" {
					t.Fatal("internal header", name)
				}
			}
			if status == 403 {
				continue
			}
			if !w.Flushed || w.Body.String() != body {
				t.Fatal("response changed")
			}
			select {
			case v := <-observed:
				if v.Status != 200 || v.RequestID == "" || v.RequestID == "spoof" || v.Records != 500 || v.Bytes != int64(len(body)) || v.Hits != 1 || v.Density != 1 || v.Truncated || v.Skipped != "" || (v.Session != "") != (id == "session") || (v.Credential != "") != (id == "credential") || (v.Fingerprint != "") != (id == "fingerprint") {
					t.Fatal("incorrect measurements", v)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("no observation")
			}
		}
	}
	g.Close()
	snap := c.Snapshot()
	if calls != 3 || g.Dropped() != 0 || len(snap.ActiveBlocks) != 3 || snap.Counters["d10_records_inspected"] != 1500 {
		t.Fatal(calls, g.Dropped(), snap.ActiveBlocks, snap.Counters)
	}
	for _, block := range snap.ActiveBlocks {
		if block.Reason != enforce.ExfilBlock {
			t.Fatal(block.Reason)
		}
	}
}

func TestStreamingMeter(t *testing.T) {
	for _, tc := range []struct {
		media, body, skip string
		truncated         bool
	}{
		{"application/json", "[]" + strings.Repeat(" ", 65536), "", true},
		{"text/event-stream", "data: sample\n\n", "sse", false},
		{"text/plain", "sample", "non_json", false},
		{"application/json", "", "no_body", false},
	} {
		w := httptest.NewRecorder()
		m := &meter{ResponseWriter: w, request: httptest.NewRequest("GET", "/", nil)}
		m.Header().Set("Content-Type", tc.media)
		m.WriteHeader(201)
		if _, err := io.WriteString(m, tc.body); err != nil {
			t.Fatal(err)
		}
		m.complete = true
		m.finish()
		if v := m.report; v.Status != 201 || v.Truncated != tc.truncated || v.Skipped != tc.skip || v.Bytes != int64(len(tc.body)) || w.Body.String() != tc.body {
			t.Fatal(v)
		}
	}
}

func TestGatewayBudgetHeadersOverHTTP(t *testing.T) {
	const accept = "text/html;q=0.2, application/json"
	auth := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/authorize" || r.Header.Get("Accept") != accept || r.Header.Get("X-Forwarded-Method") != "GET" {
			t.Error("authorization lost request negotiation")
		}
		w.Header().Set("X-Trailglass-Request", "internal")
		w.Header().Set("X-Trailglass-Action", "block")
		switch r.Header.Get("X-Forwarded-Uri") {
		case "/api/large":
			enforce.WriteBudgetExceeded(w, "d_test", "route", "request_too_large", 0)
		case "/api/pending":
			enforce.WriteBudgetExceeded(w, "d_test", "route", "inflight", 1)
		default:
			enforce.WriteBudgetExceeded(w, "d_test", "route", "records", 17)
		}
	}))
	defer auth.Close()
	g, err := NewGateway(netip.MustParseAddrPort(auth.Listener.Addr().String()), "fixture")
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	app := httptest.NewServer(g.Wrap(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("denied request reached origin") })))
	defer app.Close()
	client := app.Client()
	client.Timeout = 3 * time.Second
	for _, tc := range []struct{ path, unit, retry string }{
		{"/api/export", "records", "17"}, {"/api/large", "request_too_large", ""}, {"/api/pending", "inflight", "1"},
	} {
		req, err := http.NewRequestWithContext(t.Context(), "GET", app.URL+tc.path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Accept", accept)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(resp.Body)
		if closeErr := resp.Body.Close(); err != nil || closeErr != nil {
			t.Fatal(err, closeErr)
		}
		h := resp.Header
		if resp.StatusCode != 429 || h.Get("Retry-After") != tc.retry || h.Get("X-Trailglass-Budget-Scope") != "route" || h.Get("X-Trailglass-Budget-Unit") != tc.unit || h.Get("X-Trailglass-Request") != "" || !bytes.Contains(b, []byte("d_test")) {
			t.Fatal(tc.path, resp.Status, h, string(b))
		}
	}
}

func TestGatewayDeliveryFailures(t *testing.T) {
	codes := []int{202, 400, 401, 404, 409, 410, 503, 500}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var v observation
		if err := json.NewDecoder(r.Body).Decode(&v); err != nil {
			t.Error(err)
			return
		}
		w.WriteHeader(v.Status)
	}))
	defer server.Close()
	g, err := NewGateway(netip.MustParseAddrPort(server.Listener.Addr().String()), "fixture")
	if err != nil {
		t.Fatal(err)
	}
	for _, code := range codes {
		g.enqueue(observation{Status: code})
	}
	g.Close()
	failures := g.Failures()
	if g.Dropped() != 7 {
		t.Fatal(failures)
	}
	for _, name := range []string{"invalid", "unauthorized", "unmatched_or_disabled", "conflict", "expired", "unavailable", "unexpected"} {
		if failures[name] != 1 {
			t.Fatal(name, failures)
		}
	}
}
