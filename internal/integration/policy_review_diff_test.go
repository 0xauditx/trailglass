package integration_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/0xauditx/trailglass/internal/config"
	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/history"
	"github.com/0xauditx/trailglass/internal/live"
	"github.com/0xauditx/trailglass/internal/review"
	"github.com/0xauditx/trailglass/internal/rules"
	"github.com/0xauditx/trailglass/internal/shield"
	"github.com/0xauditx/trailglass/internal/store"
	embedded "github.com/0xauditx/trailglass/rules"
)

func reviewPack(t *testing.T, scope, warning string, challenge, block int) *rules.Snapshot {
	t.Helper()
	raw, err := embedded.Builtin.ReadFile("behaviors.json")
	if err != nil {
		t.Fatal(err)
	}
	data := strings.NewReplacer(
		`"d10_exfil_budget": {`, fmt.Sprintf(`"d10_exfil_budget":{"block_scope":%q,"api_warning":%q,`, scope, warning),
		`"challenge_records": 250`, fmt.Sprintf(`"challenge_records": %d`, challenge),
		`"block_records": 500`, fmt.Sprintf(`"block_records": %d`, block),
		`"challenge_pages": 15`, `"challenge_pages": 2`,
		`"block_pages": 30`, `"block_pages": 3`,
		`"max_inflight_per_scope": 8`, `"max_inflight_per_scope": 1`,
		`"route_overrides": []`, `"route_overrides":[{"path_prefix":"/api/special/","challenge_pages":5,"block_pages":10,"challenge_records":50,"block_records":100,"challenge_bytes":4,"block_bytes":6}]`,
		`"exemptions": []`, `"exemptions":[{"id":"scheduled","paths":["/api/exempt"],"detectors":["D10"],"reason":"scheduled export"}]`,
	).Replace(string(raw))
	dir := t.TempDir()
	if err = os.WriteFile(filepath.Join(dir, "behaviors.json"), []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	pack, err := rules.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	return pack
}

type trafficStep struct {
	client, path string
	records      int
}

var workload = []trafficStep{
	{"parallel", "/api/items?hold=1", 1},
	{"parallel", "/api/items", 1}, // same credential, first response still held
	{"parallel", "/api/items", 1},
	{"reader", "/api/items", 2},
	{"reader", "/api/items", 2}, // advisory warning, reaches base limit
	{"reader", "/api/items", 1},
	{"reader", "/api/other", 1},
	{"pages", "/api/pages?page=1", 1},
	{"pages", "/api/pages?page=1", 1},
	{"pages", "/api/pages?page=2", 2},
	{"pages", "/api/pages?page=3", 1},
	{"bytes", "/api/special/private-slug", 3},
	{"bytes", "/api/special/private-slug", 1},
	{"large", "/api/items?limit=5", 2}, // extra exposure for the candidate
	{"large", "/api/items?limit=5", 2},
	{"browser", "/api/items", 2},
	{"browser", "/api/items", 1},
	{"job", "/api/exempt?limit=500", 10},
	{"job", "/api/exempt?limit=500", 10},
	{"catalog", "/mcp", 4},
	{"catalog", "/mcp", 1},   // route budget reached on the previous tool response
	{"ttl", "/api/items", 6}, // identity block installed on response
	{"ttl", "/api/other", 1},
	{"ttl", "/api/exempt", 1}, // active restrictions precede exemptions
	{"ttl", "/api/other", 1},  // after PlanTTL
}

type delivery struct {
	result         review.Outcome
	records, bytes int64
}

func driveReview(t *testing.T, pack *rules.Snapshot, mode enforce.Mode, dir string) ([]delivery, uint64) {
	t.Helper()
	const ttl = 250 * time.Millisecond
	started, release := make(chan struct{}), make(chan struct{})
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("hold") == "1" {
			close(started)
			select {
			case <-release:
			case <-r.Context().Done():
				return
			case <-time.After(3 * time.Second):
				http.Error(w, "timeout", 504)
				return
			}
		}
		n, _ := strconv.Atoi(r.Header.Get("X-Count"))
		w.Header().Set("Content-Type", "application/json")
		rows := "[" + strings.Repeat("0,", n-1) + "0]"
		if r.URL.Path == "/mcp" {
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":%q}]}}`, rows)
			return
		}
		fmt.Fprint(w, rows)
	}))
	defer origin.Close()
	templates := []string{"/mcp", "/mcp/tool/read_catalog", "/api/items", "/api/pages", "/api/other", "/api/exempt"}
	db := store.NewMemory(128)
	defer db.Close()
	cfg := config.Default()
	cfg.PlanTTL = config.Duration(ttl)
	opts := live.Options{Engine: cfg, Rules: pack, Mode: mode, Budgets: db, Timeout: time.Second}
	if dir != "" {
		h, err := history.Open(history.Options{Dir: dir, Rules: pack, Templates: templates, PlanTTL: ttl, Mode: mode})
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := h.Close(); err != nil {
				t.Error(err)
			}
		}()
		opts.History = h
	}
	c, err := live.New(opts)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	proxy, err := shield.New(origin.URL, shield.Config{Rules: pack, Tenant: "test", Templates: templates, CredentialHeaders: []string{"Authorization"}}, c)
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	do := func(step trafficStep) *httptest.ResponseRecorder {
		ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
		defer cancel()
		var r *http.Request
		if step.path == "/mcp" {
			r = httptest.NewRequestWithContext(ctx, "POST", step.path, strings.NewReader(catalogCall))
			r.Header.Set("Content-Type", "application/json")
		} else {
			r = httptest.NewRequestWithContext(ctx, "GET", step.path, nil)
		}
		r.Header.Set("Authorization", "Bearer synthetic-"+step.client)
		r.Header.Set("X-Count", strconv.Itoa(step.records))
		if step.client == "browser" {
			r.Header.Set("Accept", "text/html")
		}
		w := httptest.NewRecorder()
		proxy.ServeHTTP(w, r)
		return w
	}
	out := make([]delivery, len(workload))
	capture := func(i int, w *httptest.ResponseRecorder, prior uint64) {
		step := workload[i]
		d := &out[i]
		switch w.Code {
		case 200:
			d.result.Action = enforce.ActionAllow
			d.result.Warning = c.MetricsSnapshot().D10APIWarnings > prior
			var rows []int
			data := w.Body.Bytes()
			if step.path == "/mcp" {
				var envelope struct {
					Result struct{ Content []struct{ Text string } }
				}
				if err := json.Unmarshal(data, &envelope); err != nil || len(envelope.Result.Content) != 1 {
					t.Fatal("missing tool response", err)
				}
				data = []byte(envelope.Result.Content[0].Text)
			}
			if err := json.Unmarshal(data, &rows); err != nil || len(rows) != step.records {
				t.Fatal(i, "unexpected delivery")
			}
			d.records, d.bytes = int64(len(rows)), int64(w.Body.Len())
		case 429:
			if w.Header().Get("X-Trailglass-Challenge") != "" {
				d.result.Action = enforce.ActionChallenge
			} else {
				d.result.Action = enforce.ActionBlock
				d.result.RouteLimited = true
			}
		case 403:
			d.result.Action = enforce.ActionBlock
			d.result.CrossRoute = step.client == "ttl" && step.path != "/api/items"
		default:
			t.Fatal(i, w.Code)
		}
		if mode == enforce.ModeShadow && w.Code != 200 {
			t.Fatal("shadow refused", i)
		}
	}
	first := make(chan *httptest.ResponseRecorder, 1)
	go func() { first <- do(workload[0]) }()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("first admission did not reach origin")
	}
	second := do(workload[1])
	close(release)
	capture(0, <-first, 0)
	capture(1, second, 0)
	for i := 2; i < len(workload); i++ {
		if i == len(workload)-1 {
			time.Sleep(ttl + 100*time.Millisecond)
		}
		prior := c.MetricsSnapshot().D10APIWarnings
		capture(i, do(workload[i]), prior)
	}
	snapshot := c.Snapshot()
	if snapshot.Degraded != 0 || snapshot.Counters["observation_drops"] != 0 {
		t.Fatal("incomplete run")
	}
	return out, snapshot.Counters["d10_budget_reached"]
}

func TestPolicyReviewDifferential(t *testing.T) {
	base := reviewPack(t, "route", "observe", 2, 4)
	candidate := reviewPack(t, "identity", "pow", 3, 6)
	a, baseReached := driveReview(t, base, enforce.ModeEnforce, "")
	b, candidateReached := driveReview(t, candidate, enforce.ModeEnforce, "")
	dir := filepath.Join(t.TempDir(), "history")
	driveReview(t, base, enforce.ModeShadow, dir)
	// Local totals alone could also deny the second call. Check the actual
	// shared lease and settlement in the shadow capture before replay.
	var firstTool string
	var reserved, settled bool
	if err := history.Read(dir, "", func(history.Header) {}, func(e history.Event) error {
		if e.Request != nil && e.Request.Route == "/mcp/tool/read_catalog" && firstTool == "" {
			if !e.Request.MCPExport || e.Request.Method != "POST" {
				return fmt.Errorf("missing MCP export facts")
			}
			firstTool = e.RequestID
		}
		if e.RequestID == firstTool {
			switch e.Type {
			case history.LedgerReserve:
				reserved = e.Reserved
			case history.LedgerSettle:
				settled = e.Reserved && e.Records == 4
			}
		}
		return nil
	}); err != nil || !reserved || !settled {
		t.Fatal("missing shadow tool reservation or settlement", err)
	}
	var gotA, gotB []review.Outcome
	indices := map[uint64]int{}
	deliveries := 0
	report, err := review.Run(review.Options{History: dir, Candidate: candidate, OnDelivery: func(seq uint64, x, y review.Delivery) {
		i, ok := indices[seq]
		if !ok || i >= len(a) || x.Records != a[i].records || x.Bytes != a[i].bytes || y.Records != b[i].records || y.Bytes != b[i].bytes {
			t.Fatalf("response %d: delivery differs from Shield", i)
		}
		deliveries++
	}, OnDecision: func(seq uint64, x, y review.Outcome) {
		indices[seq] = len(gotA)
		gotA = append(gotA, x)
		gotB = append(gotB, y)
	}})
	if err != nil {
		t.Fatal(err)
	}
	if !report.Coverage.Complete || deliveries != len(a) || len(gotA) != len(a) || report.Candidate == nil {
		t.Fatal(report)
	}
	var extraRecords, extraBytes int64
	var deliveredA, deliveredB, bytesA, bytesB int64
	for i := range workload {
		if a[i].result != gotA[i] || b[i].result != gotB[i] {
			t.Errorf("request %d: enforce %+v / %+v, replay %+v / %+v", i, a[i].result, b[i].result, gotA[i], gotB[i])
		}
		deliveredA += a[i].records
		deliveredB += b[i].records
		bytesA += a[i].bytes
		bytesB += b[i].bytes
		if a[i].result.Action != enforce.ActionAllow {
			extraRecords += b[i].records
			extraBytes += b[i].bytes
		}
	}
	checkLiveRegression(t, report, a, b)
	x, y := report.Baseline, *report.Candidate
	if x.Records != deliveredA || y.Records != deliveredB || x.Bytes != bytesA || y.Bytes != bytesB ||
		report.AdditionalRecords != extraRecords || report.AdditionalBytes != extraBytes || extraRecords == 0 || report.NewlyDeniedIdentities == 0 ||
		x.BudgetReached != int(baseReached) || y.BudgetReached != int(candidateReached) || x.BudgetReached == 0 ||
		x.Warnings == 0 || x.RouteLimited == 0 || y.CrossRouteDenials != 2 || y.Challenged == 0 || y.IdentityBlocked == 0 ||
		!slices.ContainsFunc(report.Changes, func(c review.Change) bool { return c.Field == "api_warning" }) {
		t.Fatalf("incorrect impact %+v / %+v, exposure %d / %d, newly denied %d", x, y, report.AdditionalRecords, report.AdditionalBytes, report.NewlyDeniedIdentities)
	}
}

// Derive each pair's deltas from the two real HTTP runs, independently of replay.
func checkLiveRegression(t *testing.T, report review.Report, base, candidate []delivery) {
	t.Helper()
	type pair struct{ route, client string }
	type delta struct{ denials, identity, cross int }
	changes := map[pair]delta{}
	for i, step := range workload {
		path, _, _ := strings.Cut(step.path, "?")
		if strings.HasPrefix(path, "/api/special/") {
			path = "/api/special/"
		}
		if path == "/mcp" {
			path = "/mcp/tool/read_catalog"
		}
		k := pair{path, step.client}
		d := changes[k]
		for j, observed := range []delivery{base[i], candidate[i]} {
			if observed.result.Action != enforce.ActionBlock {
				continue
			}
			sign := 2*j - 1
			d.denials += sign
			if !observed.result.RouteLimited {
				d.identity += sign
			}
			if observed.result.CrossRoute {
				d.cross += sign
			}
		}
		changes[k] = d
	}
	routes := map[string]review.DenialRegression{}
	for k, d := range changes {
		v := routes[k.route]
		v.NetDenials += d.denials
		v.IncreasedDenials += max(0, d.denials)
		v.IncreasedIdentityBlocks += max(0, d.identity)
		v.IncreasedCrossRouteDenials += max(0, d.cross)
		if max(d.denials, d.identity, d.cross) > 0 {
			v.RegressedPairs++
		}
		routes[k.route] = v
	}
	var want review.ReportRegression
	for _, route := range report.Routes {
		v, ok := routes[route.RouteTemplate]
		if !ok || route.DenialRegression == nil || *route.DenialRegression != v {
			t.Fatalf("%s: replay %+v, enforce %+v", route.RouteTemplate, route.DenialRegression, v)
		}
		delete(routes, route.RouteTemplate)
		want.NetDenials += v.NetDenials
		want.IncreasedDenials += v.IncreasedDenials
		want.IncreasedIdentityBlocks += v.IncreasedIdentityBlocks
		want.IncreasedCrossRouteDenials += v.IncreasedCrossRouteDenials
		want.RegressedPairs += v.RegressedPairs
		if v.RegressedPairs > 0 {
			want.RegressedRoutes++
		}
	}
	if len(routes) != 0 || report.DenialRegression == nil || *report.DenialRegression != want {
		t.Fatalf("replay %+v, enforce %+v, missing routes %v", report.DenialRegression, want, routes)
	}
}

func TestPolicyReviewSameCredentialRouteChange(t *testing.T) {
	base := reviewPack(t, "route", "observe", 1, 4)
	candidate := reviewPack(t, "route", "observe", 1, 2)
	dir := filepath.Join(t.TempDir(), "history")
	routes := []string{"/api/customers", "/api/orders"}
	drive := func(t *testing.T, pack *rules.Snapshot, mode enforce.Mode, customers, orders int) {
		db := store.NewMemory(32)
		t.Cleanup(func() { db.Close() })
		opts := live.Options{Rules: pack, Mode: mode, Budgets: db}
		if mode == enforce.ModeShadow {
			h, err := history.Open(history.Options{Dir: dir, Rules: pack, Mode: mode, Templates: routes, PlanTTL: time.Minute})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := h.Close(); err != nil {
					t.Error(err)
				}
			})
			opts.History = h
		}
		c := waveCoordinator(t, opts)
		s, _ := waveProxy(t, c, shield.Config{Rules: pack, Templates: routes, CredentialHeaders: []string{"X-API-Key"}},
			func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if r.URL.Path == "/api/customers" {
					fmt.Fprint(w, "[1,2,3,4]")
				} else {
					fmt.Fprint(w, "[1,2]")
				}
			})
		key := map[string]string{"X-API-Key": "synthetic-K"}
		expectHTTP(t, s, "GET", routes[0], "", key, 200)
		expectHTTP(t, s, "GET", routes[0], "", key, customers)
		expectHTTP(t, s, "GET", routes[1], "", key, 200)
		expectHTTP(t, s, "GET", routes[1], "", key, orders)
	}
	t.Run("baseline", func(t *testing.T) { drive(t, base, enforce.ModeEnforce, 429, 200) })
	t.Run("candidate", func(t *testing.T) { drive(t, candidate, enforce.ModeEnforce, 429, 429) })
	t.Run("shadow", func(t *testing.T) { drive(t, base, enforce.ModeShadow, 200, 200) })
	report, err := review.Run(review.Options{History: dir, Candidate: candidate})
	if err != nil || !report.Coverage.Complete || report.NewlyDeniedIdentities != 0 ||
		report.NewlyDeniedRouteIdentities != 1 || len(report.Routes) != 2 {
		t.Fatal(report, err)
	}
	orders, customers := report.Routes[0], report.Routes[1]
	if orders.RouteTemplate != routes[1] || orders.Baseline.RouteLimited != 0 || orders.Candidate.RouteLimited != 1 ||
		orders.NewlyDeniedIdentities != 1 || customers.RouteTemplate != routes[0] || customers.Baseline.RouteLimited != 1 ||
		customers.Candidate.RouteLimited != 1 || customers.NewlyDeniedIdentities != 0 {
		t.Fatal(report.Routes)
	}
}
