package livedemo

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/0xauditx/trailglass/internal/console"
	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/live"
)

func TestBurst(t *testing.T) {
	var out strings.Builder
	if err := run(t.Context(), "", &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "500/1,000 delivered") || strings.Count(out.String(), "PASS  ") != 10 || !strings.Contains(out.String(), "10/10 passed") || !strings.Contains(out.String(), "0 disruptions") || !strings.Contains(out.String(), "0 degraded") {
		t.Fatal(out.String())
	}
}

type startup chan string

func (s startup) Write(p []byte) (int, error) {
	if addr, ok := strings.CutPrefix(string(p), "Live War-Room "); ok {
		s <- strings.Fields(addr)[0]
	}
	return len(p), nil
}

func startInteractive(t *testing.T) (string, context.CancelFunc) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	ready, done := make(startup, 1), make(chan error, 1)
	go func() { defer close(done); done <- run(ctx, local, ready) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	var addr string
	select {
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	case err := <-done:
		t.Fatalf("demo ended early: %v", err)
	case addr = <-ready:
	}
	if !strings.HasPrefix(addr, "http://127.0.0.1:") {
		t.Fatal("expected loopback console")
	}
	return addr, cancel
}

func TestInteractiveStartupShutdown(t *testing.T) {
	addr, cancel := startInteractive(t)
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{}}
	defer client.CloseIdleConnections()
	stream, err := client.Get(addr + "api/live/events")
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Body.Close()
	// Wait for two ticks after the initial refresh, then keep the
	// connection open across shutdown to exercise subscriber cleanup.
	const event = "data: refresh\n\n"
	const updates = event + event + event
	b := make([]byte, len(updates))
	if _, err = io.ReadFull(stream.Body, b); err != nil || string(b) != updates {
		t.Fatal("live event stream", err)
	}
	resp, err := client.Get(addr + "api/live/snapshot")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var v struct {
		live.LiveSnapshot
		Disrupted *uint64 `json:"known_benign_disrupted"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&v); err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK || v.DecoyIsolated < 3 || v.Mode != enforce.ModeEnforce || v.Disrupted == nil || *v.Disrupted != 0 || v.Degraded != 0 || v.PoWSolved != 2 || v.Counters["d10_records_inspected"] < 500 {
		t.Fatal("missing live burst results")
	}
	for _, id := range []string{"D05", "D06", "D08", "D09", "D10"} {
		if v.DetectorHits[id] == 0 {
			t.Errorf("no %s hits", id)
		}
	}
	blocks := map[string]string{}
	for _, b := range v.ActiveBlocks {
		blocks[b.Ref] = b.Reason
	}
	if len(blocks) != 4 || blocks["Worker_2"] != enforce.HoneySubmit || blocks["Scanner_Sweep"] != enforce.PathSweepBlock || blocks["Exfil_Client"] != enforce.ExfilBlock || blocks["GraphQL_Batch"] != enforce.GraphQLBlock {
		t.Fatalf("active blocks: %v", blocks)
	}
	baseline, err := client.Get(addr + "api/live/profile")
	if err != nil {
		t.Fatal(err)
	}
	defer baseline.Body.Close()
	var p live.ProfileSnapshot
	if err := json.NewDecoder(baseline.Body).Decode(&p); err != nil {
		t.Fatal(err)
	}
	routes := map[string]live.RouteProfile{}
	for _, r := range p.Routes {
		routes[r.RouteTemplate] = r
	}
	for _, route := range []string{products, profile, "/api/v1/customers", "/graphql"} {
		if r := routes[route]; r.Samples == 0 || r.MaxRecords == 0 || r.SkippedResponses != 0 {
			t.Errorf("missing or incomplete baseline for %s: %+v", route, r)
		}
	}
	if r := routes["/api/v1/customers"]; r.MaxRecords != 500 || r.MaxPages != 10 {
		t.Errorf("unexpected pagination baseline: %+v", r)
	}
	cancel()
	if _, err = io.Copy(io.Discard, stream.Body); err != nil {
		t.Error(err)
	}
}

func TestInteractiveTrigger(t *testing.T) {
	addr, _ := startInteractive(t)
	client := &http.Client{Timeout: 12 * time.Second, Transport: &http.Transport{}}
	defer client.CloseIdleConnections()
	var session struct{ Token string }
	do := func(method, path, body string, dst any) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), method, addr+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Origin", strings.TrimSuffix(addr, "/"))
		if method == "POST" {
			req.Header.Set("X-Trailglass-Operator", session.Token)
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("%s returned HTTP %d", path, resp.StatusCode)
		}
		if err := json.NewDecoder(resp.Body).Decode(dst); err != nil {
			t.Fatal(err)
		}
	}
	do("GET", "api/demo/session", "", &session)
	for _, tc := range []struct {
		body, token string
		status      int
	}{
		{`{"scenario":"mcp"}`, "", 401},
		{`{"scenario":"mcp","scenario":"graphql"}`, session.Token, 400},
		{`{"scenario":"mcp","url":"other"}`, session.Token, 400},
		{`{"scenario":"mcp"}` + strings.Repeat(" ", 256), session.Token, 400},
	} {
		req, err := http.NewRequestWithContext(t.Context(), "POST", addr+"api/demo/trigger", strings.NewReader(tc.body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Origin", strings.TrimSuffix(addr, "/"))
		req.Header.Set("X-Trailglass-Operator", tc.token)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if err := resp.Body.Close(); err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != tc.status {
			t.Fatalf("MCP trigger guard: got %d want %d", resp.StatusCode, tc.status)
		}
	}
	for i, tc := range []struct {
		mode                        string
		origin, challenged, blocked int
		summary                     string
	}{
		{"shadow", 20, 0, 0, "1,000/1,000 records leaked (shadow observe-only)"},
		{"challenge", 20, 1, 0, "PoW solved · still 1,000/1,000 leaked (challenge-only)"},
		{"enforce", 10, 1, 10, "PoW solved · circuit breaker stopped at 500/1,000 (500 protected)"},
	} {
		do("POST", "api/operator/mode", fmt.Sprintf(`{"revision":%d,"mode":%q}`, i+1, tc.mode), new(any))
		trigger := func(scenario string) console.DemoRunResult {
			t.Helper()
			var result console.DemoRunResult
			do("POST", "api/demo/trigger", fmt.Sprintf(`{"scenario":%q}`, scenario), &result)
			if result.Mode != tc.mode || result.Scenario != scenario || result.Label == "" || result.Outcome == "" || result.Summary == "" {
				t.Fatalf("unexpected %s result for %s: %+v", tc.mode, scenario, result)
			}
			return result
		}
		exfil := trigger("exfil")
		if exfil.RecordsAttempted != 1000 || exfil.RecordsDelivered != tc.origin*50 || exfil.OriginHits != tc.origin || exfil.Blocked != tc.blocked || exfil.Challenged != tc.challenged || exfil.PoWSolved != (tc.challenged == 1) || exfil.RequestsSent != 20+2*tc.challenged || exfil.Summary != tc.summary {
			t.Fatalf("unexpected pagination: %+v", exfil)
		}
		deadline := time.Now().Add(2 * time.Second)
		for {
			var budgets live.BudgetSnapshot
			do("GET", "api/live/budgets", "", &budgets)
			err := checkAPIBudgets(tc.mode, budgets)
			if err == nil {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal(err)
			}
			time.Sleep(15 * time.Millisecond)
		}
		blocked := 0
		if tc.mode == "enforce" {
			blocked = 1
			if again := trigger("exfil"); again != exfil {
				t.Fatalf("run isolation failed: %+v", again)
			}
		}
		if q := trigger("graphql"); q.RequestsSent != 2 || q.OriginHits != 2-blocked || q.Blocked != blocked {
			t.Fatalf("unexpected batch: %+v", q)
		}
		if m := trigger("mcp"); m.RequestsSent != 3 || m.OriginHits != 3-blocked || m.Blocked != blocked || m.Challenged != 0 || !strings.Contains(m.Summary, "profile HTTP 200") {
			t.Fatalf("unexpected MCP run: %+v", m)
		}
		if d := trigger("decoy"); d.RequestsSent != 2 || d.DecoyIsolated != 1 || d.OriginHits != 1-blocked || d.Blocked != blocked {
			t.Fatalf("unexpected isolation: %+v", d)
		}
		if s := trigger("path_sweep"); s.RequestsSent != 45 || s.Blocked != 6*blocked || s.Challenged != 15*tc.challenged || s.OriginHits+s.Challenged+s.Blocked != 45 {
			t.Fatalf("unexpected sweep: %+v", s)
		}
		if o := trigger("office"); o.RequestsSent != 12 || o.OriginHits != 12 || o.Summary != "12/12 HTTP 200 · 0 disrupted" {
			t.Fatalf("unexpected office traffic: %+v", o)
		}
	}
}

func checkAPIBudgets(mode string, budgets live.BudgetSnapshot) error {
	var limited, reached, warning string
	for _, row := range budgets.Rows {
		d := row.LastDecision
		if row.Scope != enforce.ScopeCredential || d == nil || string(d.Mode) != mode {
			continue
		}
		if d.BudgetScope != "route" || row.BlockRecords != 500 || row.Incomplete || row.RecordsObserved != int64(50*row.PagesObserved) {
			return fmt.Errorf("invalid credential budget: %+v, decision: %+v", row, d)
		}
		switch {
		case row.RouteTemplate == "/api/orders" && row.PagesObserved == 6 && d.Outcome == "warning_only":
			warning = row.ClientRef
		case row.RouteTemplate == "/api/customers" && row.PagesObserved == 10 && d.Outcome == "budget_reached":
			reached = row.ClientRef
		case row.RouteTemplate == "/api/customers" && mode == "enforce" && row.PagesObserved == 10 && d.Outcome == "route_limited" && d.RetryAfterSeconds > 0:
			limited = row.ClientRef
		case row.RouteTemplate == "/api/customers" && mode != "enforce" && row.PagesObserved == 11 && d.Outcome == "budget_reached":
			// Shadow and challenge still deliver page 11 and settle it.
			limited = row.ClientRef
		default:
			return fmt.Errorf("unexpected credential budget: %+v, decision: %+v", row, d)
		}
	}
	if limited == "" || limited != warning || reached == "" || limited == reached || budgets.DroppedUpdates != 0 {
		return fmt.Errorf("missing route or peer isolation in %s", mode)
	}
	return nil
}

func TestDemo429(t *testing.T) {
	h := http.Header{}
	r := result{code: 429, header: h, body: `{"error":"export_budget_exhausted","retry_after":60}`}
	h.Set("X-Trailglass-Challenge", "proof")
	if !r.challenge() || r.routeLimited() {
		t.Fatal("misclassified proof challenge")
	}
	h.Set("X-Trailglass-Budget-Scope", "route")
	h.Set("Retry-After", "60")
	if r.challenge() || r.routeLimited() {
		t.Fatal("accepted ambiguous 429")
	}
	h.Del("X-Trailglass-Challenge")
	if r.challenge() || !r.routeLimited() {
		t.Fatal("misclassified route limit")
	}
	for _, retry := range []string{"", "0", "bad", "61"} {
		h.Set("Retry-After", retry)
		if r.routeLimited() {
			t.Fatalf("accepted invalid Retry-After %q", retry)
		}
	}
	h.Set("Retry-After", "60")
	r.body = `{"error":"other","retry_after":60}`
	if r.routeLimited() {
		t.Fatal("accepted unrelated refusal")
	}
}
