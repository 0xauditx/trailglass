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
	first := c.Snapshot()
	if len(first.RecentDecisions) != 1 || first.RecentDecisions[0].Action != enforce.ActionAllow || first.Counters["d10_budget_reached"] != 1 || first.Counters["d10_exfil_blocks"] != 0 || first.Counters["d10_route_denials"] != 0 {
		t.Fatal("delivered response counted as a denial", first.Counters, first.RecentDecisions)
	}
	if rows := c.Budgets().Rows; len(rows) != 1 || rows[0].LastDecision == nil || rows[0].LastDecision.Outcome != "budget_reached" || rows[0].LastDecision.Action != enforce.ActionAllow {
		t.Fatal("missing budget reached state", rows)
	}
	h, body := request("client-a", "/api/customers", 429)
	if m := c.MetricsSnapshot(); m.D10ExfilBlocks != 1 || m.D10RouteDenials != 1 || m.D10BudgetReached != 1 || m.D10IdentityBlocks != 0 || m.ActiveBlocks != 0 {
		t.Fatal("incorrect route refusal counters", m)
	}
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
	if len(state.ActiveBlocks) != 0 || state.Degraded != 0 || state.Counters["d10_settlement_errors"] != 0 || state.Counters["store_errors"] != 0 || state.Counters["d10_records_inspected"] != 500 || state.Counters["d10_exfil_blocks"] != 1 || state.Counters["d10_route_denials"] != 1 || remediations.Load() != 0 {
		t.Fatal("unexpected enforcement state", state.Counters)
	}
	for _, d := range state.RecentDecisions {
		if d.DetectorID == "D10" && (d.Outcome != "route_limited" || d.BudgetScope != "route" || d.BudgetUnit != "records" || d.RetryAfterSeconds != 1 || !d.ExpiresAt.IsZero() || d.Action != enforce.ActionBlock || d.WouldAction != enforce.ActionBlock) {
			t.Fatal("route denial acquired a TTL or lost block authority")
		}
	}
	rows := c.Budgets().Rows
	if len(rows) == 0 || rows[0].RecordsObserved != 500 || rows[0].LastDecision == nil || rows[0].LastDecision.Action != enforce.ActionBlock || rows[0].LastDecision.Outcome != "route_limited" || rows[0].LastDecision.RetryAfterSeconds != 1 {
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
	snap := c.Snapshot()
	if snap.Counters["d10_api_warnings"] != 5 || snap.Counters["would_challenge"] != 0 || len(snap.RecentDecisions) != 8 {
		t.Fatal("incorrect warning counts", snap.Counters)
	}
	for _, d := range snap.RecentDecisions[1:6] {
		if d.Action != enforce.ActionAllow || d.WouldAction != enforce.ActionAllow || d.Outcome != "warning_only" || d.DetectorID != "D10" || len(d.ReasonCodes) != 1 || d.ReasonCodes[0] != enforce.ExfilChallenge {
			t.Fatal("advisory semantics", d)
		}
	}
	for _, d := range snap.RecentDecisions[6:] {
		if d.Action != enforce.ActionChallenge || d.Outcome != "challenge_issued" {
			t.Fatal("browser challenge", d)
		}
	}
	if snap.Challenged != 2 || snap.Allowed != 6 || snap.DetectorHits["D10"] != 7 || snap.Counters["d10_settlement_errors"] != 0 {
		t.Fatal("warning missing or enforced on API", snap.Counters)
	}
}

func TestConcurrentExportsDoNotBlockPendingUsage(t *testing.T) {
	db := store.NewMemory(16)
	t.Cleanup(func() { db.Close() })
	var blocks atomic.Int32
	c := waveCoordinator(t, live.Options{Mode: enforce.ModeEnforce, Budgets: db, OnAction: func(d live.Decision) {
		if d.Action == enforce.ActionBlock {
			blocks.Add(1)
		}
	}})
	pending, release := make(chan struct{}), make(chan struct{})
	s, _ := waveProxy(t, c, shield.Config{}, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Header.Get("X-Test-Export") == "B" {
			close(pending)
			select {
			case <-release:
				io.WriteString(w, "[]")
			case <-r.Context().Done():
			}
			return
		}
		io.WriteString(w, "["+strings.Repeat("{},", 249)+"{}]")
	})
	const path = "/api/export?limit=250"
	done := make(chan bool, 1)
	go func() {
		code, body, err := exchange(s, "GET", path, "", map[string]string{"Cookie": "sid=reader", "X-Test-Export": "B"})
		done <- err == nil && code == 200 && string(body) == "[]"
	}()
	select {
	case <-pending:
	case <-time.After(3 * time.Second):
		close(release)
		t.Fatal("second export never reached origin")
	}
	code, body, err := exchange(s, "GET", path, "", map[string]string{"Cookie": "sid=reader"})
	first := c.Snapshot()
	close(release)
	if !<-done || err != nil || code != 200 || strings.Count(string(body), "{}") != 250 {
		t.Fatal("incomplete exports", code, err)
	}
	final := c.Snapshot()
	c.Close() // Drain asynchronous remediation before asserting.
	if len(first.ActiveBlocks) != 0 || len(final.ActiveBlocks) != 0 || final.Counters["d10_exfil_blocks"] != 0 || final.Counters["d10_settlement_errors"] != 0 || first.Counters["d10_records_inspected"] != 250 || final.Counters["d10_records_inspected"] != 250 || blocks.Load() != 0 {
		t.Fatal("pending lease treated as delivered", first.Counters, final.Counters, blocks.Load())
	}
}

const catalogCall = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_catalog"}}`

func TestMCPRouteBudgetAndAllowance(t *testing.T) {
	pack := overridePack(t, "behaviors.json", `"d10_exfil_budget": {`, `"d10_exfil_budget": {"block_scope":"route","api_warning":"observe",`)
	db := store.NewMemory(32)
	t.Cleanup(func() { db.Close() })
	c := waveCoordinator(t, live.Options{Rules: pack, Mode: enforce.ModeEnforce, Budgets: db})
	c.EnableBudgetView()
	var hits atomic.Int32
	rows := "[" + strings.Repeat("{},", 499) + "{}]"
	event := "event: message\ndata: " + `{"jsonrpc":"2.0","id":1,"result":{"structuredContent":{"value":` + rows + `},"content":[{"type":"text","text":"` + rows + `"}]}}` + "\n\n"
	s, _ := waveProxy(t, c, shield.Config{Rules: pack, CredentialHeaders: []string{"X-API-Key"}, Templates: []string{"/mcp", "/api/orders"}}, func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path == "/api/orders" {
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, "[]")
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, event)
	})
	call := func(key, body string, want int) http.Header {
		t.Helper()
		r, err := http.NewRequestWithContext(t.Context(), "POST", s.URL+"/mcp", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Accept", "application/json, text/event-stream")
		r.Header.Set("Mcp-Protocol-Version", "2025-06-18")
		r.Header.Set("X-API-Key", key)
		resp, err := s.Client().Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		data, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != want || want == 200 && string(data) != event {
			t.Fatal(resp.StatusCode, want, err)
		}
		return resp.Header
	}
	call("a", catalogCall, 200)
	if h := call("a", catalogCall, 429); h.Get("Retry-After") == "" || h.Get("X-Trailglass-Budget-Unit") != "records" || hits.Load() != 1 {
		t.Fatal("denial did not isolate the tool", h, hits.Load())
	}
	if c.Snapshot().Counters["d10_records_inspected"] != 500 {
		t.Fatal("incorrect export total")
	}
	b := c.Budgets()
	if len(b.Rows) != 1 || b.Rows[0].RouteTemplate != "/mcp/tool/read_catalog" || !b.Rows[0].CanAllow || b.Rows[0].RecordsObserved != 500 {
		t.Fatal(b)
	}
	orders := strings.Replace(catalogCall, "read_catalog", "read_orders", 1)
	call("a", orders, 200)
	call("a", orders, 429)
	call("b", catalogCall, 200)
	expectHTTP(t, s, "GET", "/api/orders", "", map[string]string{"X-API-Key": "a"}, 200)
	a, err := c.CreateRouteAllowance("local", b.RulesHash, b.Rows[0].ClientRef, "/mcp/tool/read_catalog", "incident_review", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	call("a", catalogCall, 200)
	call("a", orders, 429)
	call("a", catalogCall, 200)
	batch := "[" + strings.Repeat(catalogCall+",", 20) + catalogCall + "]"
	call("a", batch, 403)
	if hits.Load() != 6 || c.Snapshot().DetectorHits["D11"] != 1 {
		t.Fatal("D11 did not remain active", hits.Load())
	}
	if _, err := c.RevokeRouteAllowance("local", a.AllowanceID); err != nil {
		t.Fatal(err)
	}
	call("a", catalogCall, 429)
	if m := c.MetricsSnapshot(); m.D10SettlementErrors != 0 || m.Degraded != 0 || m.RouteAllowanceHits != 2 || hits.Load() != 6 {
		t.Fatal(m)
	}
}
