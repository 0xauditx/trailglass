package integration_test

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/live"
	"github.com/0xauditx/trailglass/internal/shield"
	"github.com/0xauditx/trailglass/internal/store"
)

func TestRouteScopedBudgetIsolationAndRecovery(t *testing.T) {
	pack := overridePack(t, "behaviors.json", `"d10_exfil_budget": {
    "window": "60s"`, `"d10_exfil_budget": {
    "block_scope":"route", "api_warning":"observe", "window":"1s"`)
	db, err := store.OpenFile(t.TempDir(), 128)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	})
	synced, err := store.NewSyncedBlocks(t.Context(), db, 50*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := synced.Close(); err != nil {
			t.Error(err)
		}
	})
	var remediations atomic.Int32
	c := waveCoordinator(t, live.Options{Rules: pack, Mode: enforce.ModeEnforce, Budgets: db, SyncedBlocks: synced, OnAction: func(d live.Decision) {
		if d.Action == enforce.ActionBlock {
			remediations.Add(1)
		}
	}})
	c.EnableBudgetView()
	var exports atomic.Int32
	s, _ := waveProxy(t, c, shield.Config{Rules: pack, CredentialHeaders: []string{"X-API-Key"}}, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/api/customers" && r.Header.Get("X-API-Key") == "client-a" && exports.Add(1) == 1 {
			io.WriteString(w, "["+strings.Repeat("{},", 499)+"{}]")
			return
		}
		io.WriteString(w, "[]")
	})
	request := func(key, path string, want int) (http.Header, string) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), "GET", s.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-API-Key", key)
		req.Header.Set("Accept", "application/json")
		resp, err := s.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != want {
			t.Fatalf("%s got %d want %d, %v", path, resp.StatusCode, want, err)
		}
		return resp.Header, string(b)
	}
	_, data := request("client-a", "/api/customers?limit=500", 200)
	if strings.Count(data, "{}") != 500 {
		t.Fatal("incomplete first export")
	}
	h, body := request("client-a", "/api/customers", 429)
	if h.Get("Retry-After") != "1" || h.Get("X-Trailglass-Budget-Scope") != "route" || h.Get("X-Trailglass-Budget-Unit") != "records" || h.Get("X-Trailglass-Challenge") != "" || h.Get("Content-Type") != "application/json" || h.Get("Cache-Control") != "private, no-store" || h.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("incorrect budget headers")
	}
	var payload map[string]any
	if json.Unmarshal([]byte(body), &payload) != nil || len(payload) != 3 || payload["error"] != "export_budget_exhausted" || payload["retry_after"] != float64(1) || !strings.HasPrefix(bodyID(payload), "d_") {
		t.Fatal("unexpected budget payload")
	}
	request("client-a", "/api/orders", 200)
	request("client-a", "/api/profile", 200)
	request("client-b", "/api/customers", 200)
	if exports.Load() != 1 {
		t.Fatal("denied request reached upstream")
	}
	state := c.Snapshot()
	if len(state.ActiveBlocks) != 0 || state.Degraded != 0 || state.Counters["d10_settlement_errors"] != 0 || state.Counters["store_errors"] != 0 || state.Counters["d10_records_inspected"] != 500 || state.Counters["d10_exfil_blocks"] != 2 || remediations.Load() != 0 {
		t.Fatal("unexpected enforcement state", state.Counters)
	}
	for _, d := range state.RecentDecisions {
		if d.DetectorID == "D10" && (!d.ExpiresAt.IsZero() || d.Action != enforce.ActionBlock || d.WouldAction != enforce.ActionBlock) {
			t.Fatal("route denial acquired a TTL or lost block authority")
		}
	}
	rows := c.Budgets().Rows
	if len(rows) == 0 || rows[0].RecordsObserved != 500 || rows[0].LastDecision == nil || rows[0].LastDecision.Action != enforce.ActionBlock {
		t.Fatal("budget view missing route denial")
	}
	time.Sleep(time.Second + 30*time.Millisecond)
	request("client-a", "/api/customers", 200)
	if m := c.MetricsSnapshot(); m.ActiveBlocks != 0 || m.Degraded != 0 || m.D10SettlementErrors != 0 || exports.Load() != 2 {
		t.Fatal("failed to recover cleanly", m)
	}
	// The honey submission is independent of the X-API-Key identity.
	_, env := request("client-b", "/.env", 200)
	_, honey, ok := strings.Cut(env, "ADMIN_API_KEY=")
	if !ok {
		t.Fatal("expected decoy")
	}
	headers := map[string]string{"X-API-Key": "client-a", "Authorization": "Bearer " + strings.TrimSpace(honey)}
	expectHTTP(t, s, "GET", "/api/profile", "", headers, 403)
	request("client-a", "/api/orders", 403)
	request("client-b", "/api/orders", 200)
	if blocks := c.Snapshot().ActiveBlocks; len(blocks) != 1 || blocks[0].Scope != enforce.ScopeCredential || blocks[0].Reason != enforce.HoneySubmit {
		t.Fatal("D06 did not retain identity scope")
	}
}

func bodyID(payload map[string]any) string {
	id, _ := payload["decision_id"].(string)
	return id
}

func TestObserveAPIWarningNegotiation(t *testing.T) {
	pack := overridePack(t, "behaviors.json", `"d10_exfil_budget": {`, `"d10_exfil_budget": {"block_scope":"route","api_warning":"observe",`)
	db := store.NewMemory(32)
	t.Cleanup(func() { db.Close() })
	c := waveCoordinator(t, live.Options{Mode: enforce.ModeEnforce, Rules: pack, Budgets: db})
	var calls atomic.Int32
	s, _ := waveProxy(t, c, shield.Config{Rules: pack}, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if calls.Add(1) == 1 {
			io.WriteString(w, "["+strings.Repeat("{},", 249)+"{}]")
		} else {
			io.WriteString(w, "[]")
		}
	})
	for _, tc := range []struct {
		method, accept string
		status         int
	}{
		{"GET", "application/json", 200},
		{"GET", "*/*", 200},
		{"GET", "text/html;q=0", 200},
		{"GET", "text/html;q=0.4, application/json;q=0.9", 200},
		{"GET", "text/html, application/json", 200},
		{"POST", "text/html", 200},
		{"GET", "text/html;q=0.9, application/json;q=0.1", 429},
		{"GET", "text/html", 429},
	} {
		data := expectHTTP(t, s, tc.method, "/api/export", "", map[string]string{"Accept": tc.accept, "Cookie": "sid=reader"}, tc.status)
		if tc.status == 429 && !strings.Contains(string(data), "Verifying your browser") {
			t.Fatal("expected interactive challenge")
		}
	}
	if snap := c.Snapshot(); snap.Challenged != 2 || snap.Allowed != 6 || snap.DetectorHits["D10"] != 7 || snap.Counters["d10_settlement_errors"] != 0 {
		t.Fatal("warning missing or enforced on API", snap.Counters)
	}
}
