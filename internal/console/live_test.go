package console

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/0xauditx/trailglass/internal/config"
	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/live"
	"github.com/0xauditx/trailglass/internal/remediate"
	"github.com/0xauditx/trailglass/internal/store"
)

type operations struct{ canceled enforce.Target }

func (o *operations) CancelAndRevoke(tenant string, scope enforce.Scope, ref string) {
	o.canceled = enforce.Target{Tenant: tenant, Scope: scope, Ref: ref}
}
func (*operations) Dropped() uint64 { return 3 }
func (*operations) Receipts() []remediate.Receipt {
	return []remediate.Receipt{{TenantRef: "local", State: "revoked", ItemID: "private_id"}, {TenantRef: "another"}}
}

const localHost = "127.0.0.1:8787"
const testOperator = "test-only-operator"

func newRoom(t *testing.T, demo bool) (*LiveServer, *operations) {
	t.Helper()
	c, err := live.New(live.Options{Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	o := new(operations)
	opts := LiveOptions{Tenant: "local", Token: []byte(testOperator), Demo: demo, Remediation: o, KnownBenignDisrupted: func() uint64 { return 0 }}
	if demo {
		opts.Token = nil
	}
	if _, err := NewLive("0.0.0.0:8787", c, opts); err == nil {
		t.Fatal("non-loopback")
	}
	s, err := NewLive("", c, opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s, o
}

func localRequest(method, path, body string) *http.Request {
	r := httptest.NewRequest(method, "http://"+localHost+path, strings.NewReader(body))
	r.RemoteAddr = "127.0.0.1:1024"
	r.Header.Set("Origin", "http://"+localHost)
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	r.Header.Set("X-Trailglass-Operator", testOperator)
	return r
}
func issue(s *LiveServer, r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	s.HTTP.Handler.ServeHTTP(w, r)
	return w
}

func TestMetricsServer(t *testing.T) {
	c, err := live.New(live.Options{Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	s, err := MetricsServer("0.0.0.0:0", c, func() uint64 { return 3 })
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp4", s.Addr)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if !ln.Addr().(*net.TCPAddr).IP.IsUnspecified() {
		t.Fatal("metrics listener restricted to a single interface")
	}
	for _, tc := range []struct {
		method, path string
		status       int
		want         string
	}{
		{"GET", "/healthz", 200, "ok\n"},
		{"GET", "/metrics", 200, "trailglass_live_remediation_drops_total 3\n"},
		{"HEAD", "/metrics", 200, ""},
		{"HEAD", "/healthz", 200, ""},
		{"GET", "/", 404, ""},
		{"GET", "/api/live/status", 404, ""},
		{"GET", "/api/live/snapshot", 404, ""},
		{"GET", "/api/live/budgets", 404, ""},
		{"GET", "/metrics/", 404, ""},
		{"POST", "/api/operator/mode", 404, ""},
		{"POST", "/metrics", 405, ""},
		{"DELETE", "/healthz", 405, ""},
		{"OPTIONS", "/metrics", 405, ""},
	} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(tc.method, tc.path, nil)
		s.Handler.ServeHTTP(w, r)
		if w.Code != tc.status || !strings.Contains(w.Body.String(), tc.want) {
			t.Errorf("%s %s: status %d, expected %d and %q", tc.method, tc.path, w.Code, tc.status, tc.want)
		}
	}
}

type measuredStore struct {
	store.BudgetStore
	stats store.RedisStats
}

func (s measuredStore) Stats() store.RedisStats { return s.stats }

func TestStoreMetrics(t *testing.T) {
	for _, state := range []string{"absent", "0", "1"} {
		t.Run(state, func(t *testing.T) {
			var db store.BudgetStore = store.NewMemory(8)
			if state != "absent" {
				db = measuredStore{db, store.RedisStats{Commands: 12, Errors: 4, CircuitTrips: 2, CircuitOpen: state == "1", TotalLatencyNS: 125000000}}
			}
			c, err := live.New(live.Options{Budgets: db})
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			s, err := MetricsServer("127.0.0.1:0", c, nil)
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			s.Handler.ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
			body := w.Body.String()
			if w.Code != http.StatusOK {
				t.Fatal(w.Code)
			}
			if state == "absent" {
				if strings.Contains(body, "trailglass_live_store_") {
					t.Fatal("metrics reported for uninstrumented store")
				}
				return
			}
			for _, metric := range []string{
				"commands_total 12", "errors_total 4", "circuit_trips_total 2",
				"circuit_open " + state, "duration_seconds_sum 0.125",
			} {
				if strings.Count(body, "\ntrailglass_live_store_"+metric+"\n") != 1 {
					t.Errorf("expected exactly one store sample for %q", metric)
				}
			}
			if !strings.Contains(body, "# TYPE trailglass_live_store_circuit_open gauge\n") {
				t.Fatal("expected a circuit state gauge")
			}
		})
	}
}

func TestLiveConsole(t *testing.T) {
	s, _ := newRoom(t, false)
	page := issue(s, localRequest("GET", "/", ""))
	csp := page.Header().Get("Content-Security-Policy")
	html := page.Body.String()
	nonce := regexp.MustCompile(`script-src 'nonce-([^']+)';`).FindStringSubmatch(csp)
	if page.Code != 200 || nonce == nil || !strings.Contains(csp, "style-src 'nonce-"+nonce[1]+"';") || strings.Contains(csp, "unsafe-inline") {
		t.Fatal("invalid page or CSP")
	}
	for _, tag := range []string{"script", "style"} {
		if strings.Count(html, "<"+tag) != 1 || !strings.Contains(html, "<"+tag+` nonce="`+nonce[1]+`">`) {
			t.Fatal("missing nonce on", tag)
		}
	}
	if regexp.MustCompile(`(?i)<[a-z][^>]*\son[a-z]+\s*=`).MatchString(html) {
		t.Fatal("inline event handler")
	}
	for _, unsafe := range []string{"innerHTML", "__NONCE__", testOperator, "<script src="} {
		if strings.Contains(html, unsafe) {
			t.Fatal("unsafe live page")
		}
	}
	for _, want := range []string{
		"Export budgets for HTTP APIs &amp; MCP — stop valid keys and runaway AI agents from draining data behind HTTP 200.",
		"['exfil','Export budget']", "['mcp','MCP tool guard']", "['path_sweep','Path sweep']", "Budget update errors",
		"createElementNS", "Exemptions", "exemption_hits", "D10 Settle Err", "d10_settlement_errors",
		"Store Circuit", "model.store_stats", "circuit_open", "circuit_trips", "total_latency_ns", "CLOSED", "OPEN",
		"Exemption ID", "d.exemption_id", "P95 / Max Bytes", "p95_bytes", "max_bytes", "KiB", "MiB", "Truncated",
		"truncated_responses", "complete_responses", "20%", "Export disabled", "route_overrides",
		"r.skipped_responses>Math.floor(inspected/4)", ">20% skipped','badge amber'", "fmt(highCount)+' high-truncation, '+fmt(skippingCount)+' high-skipping",
		"r.truncated_responses > Math.floor(r.complete_responses / 4)", "model.block_ttl_seconds", "model.shared_store", "data.observed_at",
		"Limited · 429", "Temporarily allowed", "Request too large · 429", "Reduce page size", "No recent observations", "Retry available",
		"budgetFilters", "allowanceDialog", "pendingAllowance", "allowance_id", "retry_remaining_seconds", "r.can_allow", "model?.active_route_allowances",
		"Warning only", "Budget reached", "Next request limited", "Route limited · 429", "Other routes unaffected", "Identity blocked · 403",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("missing live UI element %q", want)
		}
	}
	if issue(s, localRequest("GET", "/api/demo/session", "")).Code != 404 {
		t.Fatal("live operator token disclosed")
	}
	r := localRequest("GET", "/", "")
	r.Host = "example.invalid:8787"
	if issue(s, r).Code != 403 {
		t.Fatal("untrusted host")
	}
	r = localRequest("GET", "/healthz", "")
	r.RemoteAddr = "192.0.2.1:1234"
	if issue(s, r).Code != 403 {
		t.Fatal("untrusted peer")
	}
	s.coord.Decide(t.Context(), live.RequestFacts{Tenant: "local", HeaderMismatch: true, ExemptionID: "ci-export", ExemptDetectors: []string{"D07"}})
	for _, path := range []string{"/api/live/snapshot", "/v1/snapshot"} {
		w := issue(s, localRequest("GET", path, ""))
		var v liveView
		if json.Unmarshal(w.Body.Bytes(), &v) != nil || v.Revision != 1 || v.KnownBenignDisrupted != nil || v.Mode != "shadow" || v.BlockTTLSeconds != 900 || v.SharedStore || len(v.Receipts) != 1 || v.Receipts[0].ItemID != "" {
			t.Fatal(path)
		}
		if !strings.Contains(w.Body.String(), `"exemption_id":"ci-export"`) || v.Counters["exemption_hits"] != 1 || strings.Contains(w.Body.String(), `"store_stats"`) {
			t.Fatal("incorrect exemption or store telemetry", path)
		}
	}
	for _, name := range []string{"blocked", "challenged", "decoy_isolated", "degraded", "remediation_drops"} {
		if !strings.Contains(issue(s, localRequest("GET", "/metrics", "")).Body.String(), "trailglass_live_"+name+"_total") {
			t.Fatal(name)
		}
	}
}

func TestLiveStoreSnapshot(t *testing.T) {
	db := store.NewMemory(8)
	defer db.Close()
	stats := store.RedisStats{Commands: 2, TotalLatencyNS: 5000000, CircuitOpen: true, CircuitTrips: 3}
	cfg := config.Default()
	cfg.PlanTTL = config.Duration(90 * time.Second)
	c, err := live.New(live.Options{Engine: cfg, StoreBackend: "redis", Budgets: measuredStore{db, stats}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	s, err := NewLive("", c, LiveOptions{Tenant: "local", Demo: true})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	w := issue(s, localRequest("GET", "/api/live/snapshot", ""))
	var v struct {
		Stats  map[string]any `json:"store_stats"`
		Shared bool           `json:"shared_store"`
		TTL    int64          `json:"block_ttl_seconds"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
		t.Fatal(err)
	}
	if !v.Shared || v.TTL != 90 || v.Stats["circuit_open"] != true || v.Stats["circuit_trips"] != 3.0 || v.Stats["commands"] != 2.0 || v.Stats["total_latency_ns"] != 5000000.0 {
		t.Fatal("wrong store stats", v.Stats)
	}
}

func TestGrafanaLivePanels(t *testing.T) {
	raw, err := os.ReadFile("../../deploy/grafana/trailglass-dashboard.json")
	if err != nil {
		t.Fatal(err)
	}
	var dashboard struct {
		SchemaVersion int
		Panels        []struct {
			ID      int
			GridPos struct{ X, Y, W, H int }
			Targets []struct{ Expr string }
		}
	}
	if err := json.Unmarshal(raw, &dashboard); err != nil {
		t.Fatal(err)
	}
	if dashboard.SchemaVersion != 39 {
		t.Fatal("unexpected Grafana schema", dashboard.SchemaVersion)
	}
	w := httptest.NewRecorder()
	writeMetrics(w, live.MetricsSnapshot{HasStoreStats: true}, 0)
	metric := regexp.MustCompile(`trailglass_live_\w+`)
	for id, want := range map[int][]string{
		9:  {"store_circuit_open", "store_commands_total", "store_errors_total", "store_circuit_trips_total", "store_duration_seconds_sum", "store_commands_total"},
		10: {"d10_settlement_errors_total", "exemption_hits_total", "route_allowance_hits_total"},
	} {
		var got []string
		for _, p := range dashboard.Panels {
			if p.ID != id {
				continue
			}
			if pos := p.GridPos; pos.X != (id-9)*12 || pos.Y != 32 || pos.W != 12 || pos.H != 8 {
				t.Errorf("panel %d grid: %+v", id, pos)
			}
			for _, target := range p.Targets {
				for _, name := range metric.FindAllString(target.Expr, -1) {
					if !strings.Contains(w.Body.String(), "\n"+name+" ") {
						t.Errorf("panel %d uses unpublished metric %s", id, name)
					}
					got = append(got, strings.TrimPrefix(name, "trailglass_live_"))
				}
			}
		}
		if !slices.Equal(got, want) {
			t.Errorf("panel %d metrics: %v, want %v", id, got, want)
		}
	}
}

func TestLiveDemoSession(t *testing.T) {
	s, _ := newRoom(t, true)
	r := localRequest("GET", "/api/demo/session", "")
	r.Header.Del("Origin")
	w := issue(s, r)
	var result struct{ Token string }
	if json.Unmarshal(w.Body.Bytes(), &result) != nil || len(result.Token) < 32 {
		t.Fatal("missing generated demo token")
	}
	r.Header.Set("Sec-Fetch-Site", "cross-site")
	if issue(s, r).Code != 403 {
		t.Fatal("cross-origin disclosure")
	}
	request := localRequest("POST", "/api/operator/mode", `{"mode":"enforce","revision":1}`)
	request.Header.Set("X-Trailglass-Operator", result.Token)
	if issue(s, request).Code != 200 {
		t.Fatal("demo session")
	}
	v := s.view()
	if !v.Demo || v.KnownBenignDisrupted == nil || v.Mode != "enforce" {
		t.Fatal("labeled demo missing")
	}
}

func TestOperator(t *testing.T) {
	s, o := newRoom(t, false)
	ctx := context.Background()
	const payload = `{"revision":1,"mode":"enforce"}`
	const change = "/api/operator/mode"
	for _, bad := range []struct {
		name, value string
		status      int
	}{
		{"Origin", "http://127.0.0.1:8788", 403}, {"Sec-Fetch-Site", "cross-site", 403},
		{"Origin", "", 403}, {"X-Trailglass-Operator", "", 401},
	} {
		r := localRequest("POST", change, payload)
		r.Header.Set(bad.name, bad.value)
		if issue(s, r).Code != bad.status {
			t.Fatal(bad.name)
		}
	}
	for _, body := range []string{payload + payload, `{"revision":1,"mode":"invalid"}`, `{"revision":1,"mode":"shadow","tenant_ref":"other"}`, `{"revision":1,"mode":"enforce","unknown":true}`} {
		if issue(s, localRequest("POST", change, body)).Code != 400 {
			t.Fatal("bad mode accepted")
		}
	}
	var wg sync.WaitGroup
	statuses := make(chan int, 2)
	for range 2 {
		wg.Add(1)
		go func() { defer wg.Done(); statuses <- issue(s, localRequest("POST", change, payload)).Code }()
	}
	wg.Wait()
	a, b := <-statuses, <-statuses
	if !(a == 200 && b == 409 || b == 200 && a == 409) {
		t.Fatal(a, b)
	}
	f := live.RequestFacts{Tenant: "local", SessionRef: "client"}
	const blocks = "/api/operator/blocks"
	const add = `{"revision":2,"scope":"session","target_ref":"client","ttl_seconds":%d,"reason":"review"}`
	for _, ttl := range []int{0, -1, 86401} {
		if issue(s, localRequest("POST", blocks, fmt.Sprintf(add, ttl))).Code != 400 {
			t.Fatal("unsafe TTL")
		}
	}
	if issue(s, localRequest("POST", blocks, fmt.Sprintf(add, 300))).Code != 200 || s.coord.Decide(ctx, f).Action != enforce.ActionBlock {
		t.Fatal("block not enforced")
	}
	if issue(s, localRequest("DELETE", blocks, `{"revision":3,"scope":"session","target_ref":"client"}`)).Code != 200 || s.coord.Decide(ctx, f).Action != enforce.ActionAllow || o.canceled != (enforce.Target{Tenant: "local", Scope: enforce.Session, Ref: "client"}) {
		t.Fatal("unblock failed")
	}
	if issue(s, localRequest("POST", "/api/operator/allowlist", `{"revision":4,"scope":"session","target_ref":"client","ttl_seconds":900}`)).Code != 200 {
		t.Fatal("allowlist")
	}
	f.RouteTemplate = "/objects/{id}"
	f.IsChallengeEligible = true
	for i := range 20 {
		f.ObjectID = fmt.Sprint(i)
		if s.coord.Decide(ctx, f).Action != enforce.ActionAllow {
			t.Fatal("allowlist ineffective")
		}
	}
	v := s.view()
	if v.Revision != 5 || len(v.Audit) != 4 || v.Audit[1].Reason != "review" || v.Audit[2].Action != "unblock" {
		t.Fatal("audit history")
	}
	v.Audit[0].Mode = "shadow"
	if s.view().Audit[0].Mode != "enforce" {
		t.Fatal("mutable history")
	}
}

func TestLiveStream(t *testing.T) {
	s, _ := newRoom(t, false)
	r := localRequest("GET", "/api/live/events", "")
	ctx, cancel := context.WithCancel(r.Context())
	cancel()
	w := &streamRecorder{ResponseRecorder: httptest.NewRecorder()}
	s.HTTP.Handler.ServeHTTP(w, r.WithContext(ctx))
	if w.Body.String() != "data: refresh\n\n" || len(w.deadlines) != 2 || !w.deadlines[1].IsZero() {
		t.Fatal("stream deadline")
	}
	for range 32 {
		if s.hub.subscribe() == nil {
			t.Fatal("early stream rejection")
		}
	}
	if issue(s, r).Code != 503 {
		t.Fatal("stream limit")
	}
	s.Close()
	if issue(s, r).Code != 503 {
		t.Fatal("subscription after close")
	}
}

type metricAudit struct{ decisions chan live.Decision }

func (a metricAudit) Log(d live.Decision) { a.decisions <- d.Clone() }
func (a metricAudit) Dropped() uint64     { return 7 }

func TestLiveDetectorMetrics(t *testing.T) {
	audit := metricAudit{make(chan live.Decision, 4)}
	c, err := live.New(live.Options{Mode: enforce.ModeEnforce, Timeout: time.Second, AuditLog: audit})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	room, err := NewLive("", c, LiveOptions{Tenant: "local", Demo: true})
	if err != nil {
		t.Fatal(err)
	}
	defer room.Close()
	f := live.RequestFacts{Tenant: "local", SessionRef: "private_session", JA4: "t13d1516h2_8daaf6152771_ab7e3b40a677", HeaderMismatch: true, RouteTemplate: "/api/private"}
	c.Decide(t.Context(), f)
	r := f.Response()
	r.Status = 200
	r.RecordCount = 500
	c.Observe(r)
	for _, reason := range []string{"unsupported_encoding", "private_label"} {
		c.Observe(live.ResponseFacts{Tenant: f.Tenant, Status: 200, SkippedReason: reason})
	}
	snap := c.Snapshot()
	wantDetectors := 9
	if _, hasMCP := snap.DetectorHits["D11"]; hasMCP {
		wantDetectors++
	}
	if len(snap.DetectorHits) != wantDetectors || snap.DetectorHits["D07"] != 1 || snap.DetectorHits["D10"] != 1 || len(audit.decisions) != 2 {
		t.Fatal("request or response decision missing", snap.DetectorHits)
	}
	if (<-audit.decisions).DetectorID != "D07" {
		t.Fatal("request not audited")
	}
	if d := <-audit.decisions; d.DetectorID != "D10" || d.JA4 != f.JA4 || d.Action != enforce.ActionBlock {
		t.Fatal("bad response audit")
	}
	w := issue(room, localRequest("GET", "/metrics", ""))
	body := w.Body.String()
	if w.Code != 200 || strings.Contains(body, "private") || !strings.Contains(w.Header().Get("Content-Type"), "version=0.0.4") {
		t.Fatal("unsafe metrics")
	}
	for _, sample := range []string{
		`detector_hits_total{detector="D08"} 0`, `detector_hits_total{detector="D10"} 1`, `d10_records_inspected_total 500`,
		`d10_responses_skipped_total{reason="unsupported_encoding"} 1`, `d10_responses_skipped_total{reason="other"} 1`,
		"d10_api_warnings_total 0", "d10_budget_reached_total 0", "d10_identity_blocks_total 1", "d10_route_denials_total 0",
		"d10_responses_total 3", "d10_exfil_blocks_total 1", "audit_log_drops_total 7", "decide_duration_seconds_count 1", "active_blocks 1",
	} {
		if !strings.Contains(body, "\ntrailglass_live_"+sample+"\n") {
			t.Fatal("missing", sample)
		}
	}
	if len(snap.DecideDuration) != 8 || snap.DecideDurationSum <= 0 {
		t.Fatal("missing duration data")
	}
	var last uint64
	for i, le := range []string{"0.0001", "0.0005", "0.001", "0.005", "0.01", "0.025", "0.05", "+Inf"} {
		bucket := snap.DecideDuration[i]
		if bucket.UpperBound != le || bucket.Count < last || !strings.Contains(body, fmt.Sprintf("trailglass_live_decide_duration_seconds_bucket{le=%q} %d\n", le, bucket.Count)) {
			t.Fatal("invalid bucket", le)
		}
		last = bucket.Count
	}
	if last != 1 {
		t.Fatal("inconsistent histogram")
	}
}

func TestDemoTrigger(t *testing.T) {
	c, err := live.New(live.Options{Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	const path = "/api/demo/trigger"
	const body = `{"scenario":"exfil"}`
	request := func() *http.Request { return localRequest("POST", path, body) }
	started := make(chan struct{})
	var s *LiveServer
	trigger := func(ctx context.Context, scenario string) (DemoRunResult, error) {
		if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) > 10*time.Second {
			return DemoRunResult{}, fmt.Errorf("expected bounded trigger context")
		}
		switch scenario {
		case "office":
			close(started)
			<-ctx.Done()
			return DemoRunResult{}, ctx.Err()
		case "graphql":
			return DemoRunResult{}, context.DeadlineExceeded
		case "path_sweep":
			issue(s, localRequest("POST", "/api/operator/mode", `{"revision":4,"mode":"shadow"}`))
		}
		return DemoRunResult{Mode: string(c.Snapshot().Mode), Scenario: scenario}, nil
	}
	opts := LiveOptions{Tenant: "local", Token: []byte(testOperator), DemoTrigger: trigger}
	prod, err := NewLive("", c, opts)
	if err != nil {
		t.Fatal(err)
	}
	defer prod.Close()
	disabled, _ := newRoom(t, true)
	for _, room := range []*LiveServer{prod, disabled} {
		if issue(room, request()).Code != 404 {
			t.Fatal("unexpected demo trigger")
		}
	}
	opts.Demo = true
	s, err = NewLive("", c, opts)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, bad := range []struct {
		name, value string
		status      int
	}{
		{"Origin", "", 403}, {"Origin", "http://127.0.0.1:8788", 403}, {"Sec-Fetch-Site", "cross-site", 403},
		{"X-Trailglass-Operator", "", 401}, {"X-Trailglass-Operator", "wrong", 401},
	} {
		r := request()
		r.Header.Del(bad.name)
		if bad.value != "" {
			r.Header.Set(bad.name, bad.value)
		}
		if issue(s, r).Code != bad.status {
			t.Fatal(bad.name)
		}
	}
	r := request()
	r.Header.Add("X-Trailglass-Operator", testOperator)
	if issue(s, r).Code != 401 {
		t.Fatal("duplicate token")
	}
	for _, invalid := range []string{"", "null", "{}", body + body, body + strings.Repeat(" ", 257-len(body)),
		`{"scenario":"other"}`, `{"scenario":"exfil","url":"test"}`, `{"Scenario":"exfil"}`,
		`{"scenario":"exfil","scenario":"decoy"}`, `{"scenario":"exfil"`} {
		if issue(s, localRequest("POST", path, invalid)).Code != 400 {
			t.Fatalf("accepted invalid scenario %q", invalid)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	done := make(chan int, 1)
	go func() {
		done <- issue(s, localRequest("POST", path, `{"scenario":"office"}`).WithContext(ctx)).Code
	}()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if issue(s, request()).Code != 409 {
		t.Fatal("parallel demo trigger")
	}
	cancel()
	if <-done != 500 {
		t.Fatal("expected canceled demo to fail")
	}
	for i, mode := range []string{"shadow", "challenge", "enforce"} {
		change := fmt.Sprintf(`{"revision":%d,"mode":%q}`, i+1, mode)
		if issue(s, localRequest("POST", "/api/operator/mode", change)).Code != 200 {
			t.Fatal("mode change", mode)
		}
		w := issue(s, request())
		var result DemoRunResult
		if w.Code != 200 || w.Header().Get("Content-Type") != "application/json" || json.Unmarshal(w.Body.Bytes(), &result) != nil || result.Scenario != "exfil" || result.Mode != mode {
			t.Fatalf("demo response in %s: %d %+v", mode, w.Code, result)
		}
	}
	if issue(s, localRequest("POST", path, `{"scenario":"graphql"}`)).Code != 504 {
		t.Fatal("expected timeout")
	}
	if issue(s, localRequest("POST", path, `{"scenario":"path_sweep"}`)).Code != 409 {
		t.Fatal("accepted mixed-mode result")
	}
}

func TestReadinessDuringDrain(t *testing.T) {
	c, err := live.New(live.Options{Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ready := func() bool { return ctx.Err() == nil }
	metrics, err := MetricsServer(":0", c, nil, ready)
	if err != nil {
		t.Fatal(err)
	}
	ui, err := NewLive("", c, LiveOptions{Tenant: "local", Token: []byte(testOperator), Ready: ready})
	if err != nil {
		t.Fatal(err)
	}
	defer ui.Close()
	for _, tc := range []struct {
		path   string
		status int
		body   string
	}{
		{"/readyz", 200, "ok\n"}, {"/readyz", 503, "draining\n"}, {"/healthz", 200, "ok\n"},
	} {
		if tc.status == 503 {
			cancel()
		}
		for _, srv := range []*http.Server{metrics, ui.HTTP} {
			w := httptest.NewRecorder()
			srv.Handler.ServeHTTP(w, localRequest("GET", tc.path, ""))
			if w.Code != tc.status || w.Body.String() != tc.body || w.Header().Get("Cache-Control") != "no-store" {
				t.Errorf("%s: %d %q", tc.path, w.Code, w.Body.String())
			}
		}
	}
}

func TestLiveWouldMetrics(t *testing.T) {
	s, _ := newRoom(t, false)
	for i, mode := range []enforce.Mode{enforce.ModeShadow, enforce.ModeChallenge, enforce.ModeEnforce} {
		s.coord.SetMode(mode)
		f := live.RequestFacts{Tenant: "local", SessionRef: "reader", RouteTemplate: "/graphql", IsChallengeEligible: true, GraphQLAliases: 16}
		s.coord.Decide(t.Context(), f)
		f.GraphQLAliases = 31
		s.coord.Decide(t.Context(), f)
		w := issue(s, localRequest("GET", "/metrics", ""))
		for metric, count := range map[string]int{"would_challenge": 1, "would_block": min(i+1, 2), "challenged": i, "blocked": max(0, i-1)} {
			want := fmt.Sprintf("\ntrailglass_live_%s_total %d\n", metric, count)
			if w.Code != 200 || strings.Count(w.Body.String(), want) != 1 || strings.Contains(w.Body.String(), "trailglass_live_"+metric+"_total{") {
				t.Fatalf("%s: expected %q", mode, want)
			}
		}
	}
}
