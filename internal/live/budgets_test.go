package live

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/rules"
	"github.com/0xauditx/trailglass/internal/store"
	embedded "github.com/0xauditx/trailglass/rules"
)

// Observe hands off to the tenant shard before the view FIFO.
func observedBudgets(c *Coordinator) BudgetSnapshot {
	c.Snapshot()
	return c.Budgets()
}

func TestBudgetViewShadowCredentials(t *testing.T) {
	c := create(t, Options{Timeout: time.Second})
	if s := c.Budgets(); s.Rows == nil || len(s.Rows) != 0 || c.view.Load() != nil {
		t.Fatal(s)
	}
	c.EnableBudgetView()
	c.EnableBudgetView()
	f := RequestFacts{Tenant: "privateTenant", NetworkRef: "privateNetwork", RouteTemplate: "/api/items/{id}", RawPath: "/api/items/42?private", Method: "GET", IsChallengeEligible: true}
	for i, n := range []int{20, 1} {
		f.CredentialRef = "privateCredential" + strings.Repeat("a", 32) + strconv.Itoa(i)
		for range n {
			c.Decide(t.Context(), f)
			r := f.Response()
			r.Status, r.RecordCount, r.BytesObserved, r.BudgetRouteKey = 200, 50, 100, "privateLease"
			c.Observe(r)
		}
	}
	s := observedBudgets(c)
	if len(s.Rows) != 2 || s.Limited || s.DroppedUpdates != 0 || s.WindowMS != 60000 || s.RulesHash != c.Rules().Hash() {
		t.Fatal(s)
	}
	a, b := s.Rows[0], s.Rows[1]
	if a.Scope != enforce.ScopeCredential || b.Scope != a.Scope || a.ClientRef == "" || a.ClientRef == b.ClientRef || a.RecordsObserved != 1000 || b.RecordsObserved != 50 || a.CompleteResponses != 20 || a.BlockRecords != 500 || a.ChallengeRecords != 250 || a.BytesObserved != 2000 || a.BlockBytes != 0 || a.Incomplete {
		t.Fatal(s)
	}
	if d := a.LastDecision; d == nil || d.Mode != enforce.ModeShadow || d.Action != enforce.ActionAllow || d.WouldAction != enforce.ActionBlock || d.DetectorID != "D10" || d.At.After(a.LastSeen) {
		t.Fatal(d)
	}
	data, err := json.Marshal(s)
	if err != nil || strings.Contains(string(data), "private") {
		t.Fatal("unsafe snapshot", err)
	}
	a.LastDecision.DetectorID = "changed"
	if c.Budgets().Rows[0].LastDecision.DetectorID != "D10" {
		t.Fatal("mutable decision escaped")
	}
}

func TestBudgetViewResponseQuality(t *testing.T) {
	c := create(t, Options{})
	c.EnableBudgetView()
	for _, r := range []ResponseFacts{
		{BytesObserved: 101}, {RecordCount: 2, BytesObserved: 22, Truncated: true},
		{BytesObserved: 40, SkippedReason: "non_json"}, {},
	} {
		r.Tenant, r.FingerprintRef, r.RouteTemplate, r.Status = "t", "privateFP", "/feed", 200
		c.Observe(r)
	}
	s := observedBudgets(c)
	if len(s.Rows) != 1 {
		t.Fatal(s)
	}
	r := s.Rows[0]
	if r.Scope != enforce.FingerprintNet || r.LastDecision != nil || r.BytesObserved != 163 || r.RecordsObserved != 2 || r.CompleteResponses != 1 || r.TruncatedResponses != 1 || r.SkippedResponses != 1 || !r.Incomplete {
		t.Fatal(r)
	}
}

func TestBudgetViewExclusions(t *testing.T) {
	c := create(t, Options{Timeout: time.Second})
	c.EnableBudgetView()
	c.AddAllowlist(enforce.Target{Tenant: "t", Scope: enforce.Session, Ref: "allowed"}, time.Minute)
	for _, f := range []RequestFacts{
		{RouteTemplate: "/items"}, {SessionRef: "s", RawPath: "/secret"},
		{SessionRef: "s", RouteTemplate: "/items?key=secret"}, {SessionRef: "s", RouteTemplate: "/items/123"},
		{SessionRef: "s", RouteTemplate: "/items/192.0.2.1"}, {SessionRef: "allowed", RouteTemplate: "/items"},
		{SessionRef: "s", RouteTemplate: "/items", ExemptDetectors: []string{"D10"}},
		{SessionRef: "s", RouteTemplate: "/items", WorkloadClass: "authorized_batch"},
	} {
		f.Tenant = "t"
		c.Decide(t.Context(), f)
		r := f.Response()
		r.Status, r.RecordCount = 200, 1
		c.Observe(r)
	}
	if s := observedBudgets(c); s.Rows == nil || len(s.Rows) != 0 {
		t.Fatal(s)
	}
}

func TestBudgetViewFinalSharedDecision(t *testing.T) {
	db := store.NewMemory(16)
	t.Cleanup(func() { db.Close() })
	c := create(t, Options{Mode: enforce.ModeEnforce, Budgets: db, Timeout: time.Second})
	c.EnableBudgetView()
	f := RequestFacts{Tenant: "t", SessionRef: "reader", Method: "GET", RouteTemplate: "/api/export", PageSize: 501}
	d := c.Decide(t.Context(), f)
	s := c.Budgets()
	if d.Action != enforce.ActionBlock || len(s.Rows) != 1 || s.Rows[0].LastDecision == nil || s.Rows[0].LastDecision.Action != d.Action || s.Rows[0].LastDecision.DetectorID != "D10" || s.Rows[0].RecordsObserved != 0 {
		t.Fatal(d, s)
	}
}

func TestBudgetViewSharedChallengeRollback(t *testing.T) {
	db := store.NewMemory(16)
	t.Cleanup(func() { db.Close() })
	c := create(t, Options{Mode: enforce.ModeChallenge, Budgets: db, Timeout: time.Second})
	peer := create(t, Options{Budgets: db, Timeout: time.Second})
	f := RequestFacts{Tenant: "t", SessionRef: "reader", Method: "GET", RouteTemplate: "/api/export", PageSize: 250, IsChallengeEligible: true}
	grant := peer.Decide(t.Context(), f)
	r := f.Response()
	r.Status, r.RecordCount = 200, 250
	r.ReservedCost, r.BudgetRouteKey, r.BudgetWindow = grant.ReservedCost, grant.BudgetRouteKey, grant.BudgetWindow
	peer.Observe(r)
	c.EnableBudgetView()
	d := c.Decide(t.Context(), f)
	s := c.Budgets()
	if d.Action != enforce.ActionChallenge || d.ReservedCost != 0 || len(s.Rows) != 1 || s.Rows[0].LastDecision == nil || s.Rows[0].LastDecision.Action != d.Action || s.Rows[0].RecordsObserved != 0 {
		t.Fatal("shared challenge missing")
	}
	f.PoWPassed = true
	if d = c.Decide(t.Context(), f); d.Action != enforce.ActionAllow || d.ReservedCost != 250 {
		t.Fatal("challenge was not rolled back")
	}
	r.ReservedCost, r.BudgetRouteKey, r.BudgetWindow = d.ReservedCost, d.BudgetRouteKey, d.BudgetWindow
	c.Observe(r)
	if s = observedBudgets(c); len(s.Rows) != 1 || s.Rows[0].RecordsObserved != 250 || s.Rows[0].LastDecision.Action != enforce.ActionAllow {
		t.Fatal(s)
	}
}

func TestBudgetViewRuleIsolation(t *testing.T) {
	c := create(t, Options{})
	c.EnableBudgetView()
	old := c.Rules()
	r := ResponseFacts{Tenant: "t", SessionRef: "reader", Status: 200, RouteTemplate: "/api/export", RecordCount: 42}
	c.Observe(r)
	if s := observedBudgets(c); len(s.Rows) != 1 || s.Rows[0].BlockRecords != 500 {
		t.Fatal(s)
	}
	dir := t.TempDir()
	data, err := embedded.Builtin.ReadFile("behaviors.json")
	if err != nil {
		t.Fatal(err)
	}
	raw := strings.Replace(string(data), `"route_overrides": []`, `"route_overrides": [
	{"path_prefix":"/api","challenge_records":80,"block_records":100,"challenge_pages":2,"block_pages":5},
	{"path_prefix":"/api/export","challenge_records":10,"block_records":20,"challenge_pages":2,"block_pages":5,"challenge_bytes":200,"block_bytes":300}]`, 1)
	if err := os.WriteFile(filepath.Join(dir, "behaviors.json"), []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	next, err := rules.Load(dir)
	if err != nil || !c.SetRules(next) {
		t.Fatal(err)
	}
	c.ObserveWithRules(r, old)
	if s := observedBudgets(c); s.RulesHash != next.Hash() || len(s.Rows) != 0 {
		t.Fatal(s)
	}
	r.RecordCount = 4
	c.Observe(r)
	c.ObserveWithRules(r, old)
	s := observedBudgets(c)
	if len(s.Rows) != 1 {
		t.Fatal(s)
	}
	got := s.Rows[0]
	if got.RecordsObserved != 4 || got.ChallengeRecords != 10 || got.BlockRecords != 20 || got.ChallengeBytes != 200 || got.BlockBytes != 300 {
		t.Fatal(got)
	}
	c.SetRules(next)
	if len(c.Budgets().Rows) != 1 {
		t.Fatal("same rules reset the view")
	}
	c.SetRules(old)
	c.SetRules(next)
	if len(c.Budgets().Rows) != 0 {
		t.Fatal("rapid rollback restored stale rows")
	}
}

func TestBudgetViewRingAndExpiry(t *testing.T) {
	v := budgetView{policy: rules.ExfilBudget{Window: rules.Window(time.Minute)}, rows: make(map[budgetKey]*budgetWindow)}
	now := time.Now().UTC()
	u := budgetUpdate{key: budgetKey{enforce.Target{Tenant: "t", Scope: enforce.Session, Ref: "s"}, "/api"}, limits: rules.Limits{ChallengeRecords: 250, BlockRecords: 500}}
	for i := range 129 {
		u.sample = budgetSample{at: now.Add(time.Duration(i) * time.Millisecond), records: 1, bytes: 10}
		v.apply(u)
	}
	if s := v.snapshot(now.Add(time.Second)); len(s.Rows) != 1 || !s.Rows[0].Incomplete || s.Rows[0].RecordsObserved != 128 || s.Rows[0].BytesObserved != 1280 {
		t.Fatal(s)
	}
	if s := v.snapshot(now.Add(time.Minute + time.Millisecond)); len(s.Rows) != 1 || s.Rows[0].Incomplete || s.Rows[0].RecordsObserved != 127 {
		t.Fatal(s)
	}
	if s := v.snapshot(now.Add(2 * time.Minute)); len(s.Rows) != 0 || s.Rows == nil || len(v.rows) != 0 {
		t.Fatal(s)
	}
}

func TestBudgetViewBoundsAndOrdering(t *testing.T) {
	v := budgetView{policy: rules.ExfilBudget{Window: rules.Window(time.Minute)}, rows: make(map[budgetKey]*budgetWindow)}
	now := time.Now().UTC()
	for i := range 257 {
		u := budgetUpdate{key: budgetKey{enforce.Target{Tenant: "t" + strconv.Itoa(i), Scope: enforce.Session, Ref: "same"}, "/api"}, limits: rules.Limits{ChallengeRecords: 250, BlockRecords: 500, BlockBytes: 1000, ChallengeBytes: 500},
			sample: budgetSample{at: now.Add(time.Duration(i) * time.Millisecond), records: 1}}
		switch i {
		case 0:
			u.sample.records = 2000 // oldest, evicted
		case 1:
			u.sample.bytes = 3000
		case 2:
			u.sample.records = 1000
		}
		v.apply(u)
	}
	s := v.snapshot(now.Add(time.Second))
	if len(v.rows) != 256 || !s.Limited || len(s.Rows) != 64 || s.Rows[0].BytesObserved != 3000 || s.Rows[1].RecordsObserved != 1000 || !s.Rows[2].LastSeen.Equal(now.Add(256*time.Millisecond)) {
		t.Fatal("wrong bounds or ordering")
	}
}

func TestBudgetViewSaturation(t *testing.T) {
	c := create(t, Options{Timeout: time.Second})
	c.EnableBudgetView()
	v := c.view.Load()
	// Stall only the view owner on an unbuffered test reply.
	hold := make(chan BudgetSnapshot)
	v.updates <- budgetUpdate{reply: hold}
	defer func() { <-hold }()
	f := RequestFacts{Tenant: "t", SessionRef: "s", RouteTemplate: "/api"}
	for range 256 {
		v.updates <- budgetUpdate{key: budgetKey{f.target(), f.RouteTemplate}}
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.Decide(t.Context(), f)
		r := f.Response()
		r.Status, r.RecordCount = 200, 3
		c.Observe(r)
		c.Snapshot()
	}()
	select {
	case <-done:
		if len(v.updates) != 256 || v.dropped.Load() != 2 {
			t.Fatal(len(v.updates), v.dropped.Load())
		}
	case <-time.After(2 * time.Second):
		t.Fatal("saturated view blocked traffic")
	}
}

func TestBudgetViewConcurrentClose(t *testing.T) {
	c := create(t, Options{})
	c.EnableBudgetView()
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c.EnableBudgetView()
			for range 20 {
				c.Observe(ResponseFacts{Tenant: "t", SessionRef: "s", RouteTemplate: "/items", Status: 200, RecordCount: 1})
				c.Budgets()
			}
		}()
	}
	c.Close()
	wg.Wait()
}

func TestBudgetViewDisabledAllocations(t *testing.T) {
	c := create(t, Options{})
	f := RequestFacts{Tenant: "t", NetworkRef: "n", RouteTemplate: "/feed", pack: c.Rules()}
	r := f.Response()
	e := f.pack.DetectorRules().ExfilBudget
	if n := testing.AllocsPerRun(1000, func() {
		c.budgetDecision(&f, &Decision{})
		c.budgetResponse(&f, &r, time.Time{}, f.pack, &e)
	}); n != 0 {
		t.Fatalf("disabled view added %g allocations", n)
	}
}

func BenchmarkBudgetView(b *testing.B) {
	for _, name := range []string{"Disabled", "Enabled"} {
		b.Run(name, func(b *testing.B) {
			c := create(b, Options{})
			if name == "Enabled" {
				c.EnableBudgetView()
			}
			f := RequestFacts{Tenant: "t", SessionRef: "s", RouteTemplate: "/feed", pack: c.Rules()}
			r := f.Response()
			r.Status, r.RecordCount, r.BytesObserved = 200, 50, 1024
			e := f.pack.DetectorRules().ExfilBudget
			d := Decision{DecidedAt: time.Now(), Action: enforce.ActionAllow}
			b.ReportAllocs()
			for b.Loop() {
				c.budgetDecision(&f, &d)
				c.budgetResponse(&f, &r, d.DecidedAt, f.pack, &e)
			}
		})
	}
}

func TestBudgetOutcomeProjection(t *testing.T) {
	route := routeRules(t)
	for _, tc := range []struct {
		pack                 *rules.Snapshot
		mode                 enforce.Mode
		browser              bool
		records              int
		bytes                int64
		outcome, scope, unit string
	}{
		{route, enforce.ModeShadow, false, 250, 0, "warning_only", "route", "records"},
		{route, enforce.ModeShadow, true, 250, 0, "would_challenge", "route", "records"},
		{route, enforce.ModeChallenge, true, 0, 1000, "challenge_issued", "route", "bytes"},
		{route, enforce.ModeShadow, false, 0, 2000, "would_route_limit", "route", "bytes"},
		{route, enforce.ModeEnforce, false, 500, 0, "route_limited", "route", "records"},
		{nil, enforce.ModeChallenge, false, 500, 0, "would_identity_block", "identity", "records"},
		{nil, enforce.ModeEnforce, false, 500, 0, "identity_blocked", "identity", "records"},
	} {
		t.Run(tc.outcome, func(t *testing.T) {
			c := create(t, Options{Rules: tc.pack, Mode: tc.mode, Timeout: time.Second})
			c.EnableBudgetView()
			f := RequestFacts{Tenant: "t", SessionRef: "reader", RouteTemplate: "/api/export", Method: "GET", IsChallengeEligible: true, BrowserNavigation: tc.browser}
			r := f.Response()
			r.Status, r.RecordCount, r.BytesObserved = 200, tc.records, tc.bytes
			c.Observe(r)
			// A response-triggered identity block is itself the decision.
			if tc.outcome != "identity_blocked" {
				c.Admit(t.Context(), f)
			}
			s := c.Snapshot()
			rows := c.Budgets().Rows
			if len(rows) != 1 || rows[0].LastDecision == nil || len(s.RecentDecisions) != 1 {
				t.Fatal(rows, s.RecentDecisions)
			}
			d, last := s.RecentDecisions[0], rows[0].LastDecision
			if d.Outcome != tc.outcome || d.BudgetScope != tc.scope || d.BudgetUnit != tc.unit || last.Outcome != d.Outcome || last.BudgetScope != d.BudgetScope || last.BudgetUnit != d.BudgetUnit || last.RetryAfterSeconds != d.RetryAfterSeconds {
				t.Fatal(d, *last)
			}
			if (s.Counters["d10_api_warnings"] == 1) != (tc.outcome == "warning_only") || (s.Counters["would_challenge"] == 1) != (tc.outcome == "would_challenge") || (s.Counters["d10_identity_blocks"] == 1) != (tc.outcome == "identity_blocked") || (s.Counters["d10_route_denials"] == 1) != (tc.outcome == "route_limited") {
				t.Fatal(s.Counters)
			}
		})
	}
}

func TestBudgetObservedPages(t *testing.T) {
	c := create(t, Options{Rules: routeRules(t), Timeout: time.Second})
	c.EnableBudgetView()
	f := RequestFacts{Tenant: "t", SessionRef: "reader", Method: "GET", RouteTemplate: "/api/items"}
	for i := range 16 {
		f.PaginationStep = "private-step-" + strconv.Itoa(i%15)
		c.Admit(t.Context(), f)
		r := f.Response()
		r.Status, r.RecordCount = 200, 1
		c.Observe(r)
	}
	s := observedBudgets(c)
	if len(s.Rows) != 1 || s.Rows[0].PagesObserved != 15 || s.Rows[0].BlockPages != 30 || s.Rows[0].LastDecision == nil || s.Rows[0].LastDecision.BudgetUnit != "pages" || s.Rows[0].LastDecision.Outcome != "warning_only" {
		t.Fatal(s.Rows)
	}
	if b, err := json.Marshal(s); err != nil || strings.Contains(string(b), "private-step") {
		t.Fatal("exposed page identifier", err)
	}
}

func TestMCPBudgetCardinality(t *testing.T) {
	const capacity = 32
	c := create(t, Options{Rules: routeRules(t)})
	w := worker{c: c}
	w.initWindows(capacity, 1)
	e := c.Rules().DetectorRules().ExfilBudget
	v := budgetView{rows: make(map[budgetKey]*budgetWindow), policy: e}
	now := time.Now()
	for i := range 4096 {
		r := mcpRequest(t, c, "test", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"unknown_`+strconv.Itoa(i)+`"}}`)
		if !strings.HasPrefix(r.RouteTemplate, "/mcp/tool/unknown_") {
			t.Fatal(r.RouteTemplate)
		}
		w.exfil(r, 1, 0, 1, now, e)
		v.apply(budgetUpdate{key: budgetKey{r.target(), r.RouteTemplate}, sample: budgetSample{at: now, records: 1}, limits: e.Limits})
		if w.routes.Len() > capacity || len(v.rows) > budgetCapacity {
			t.Fatal("unbounded tool state")
		}
	}
	if w.routes.Len() != capacity || len(v.rows) != budgetCapacity {
		t.Fatal(w.routes.Len(), len(v.rows))
	}
}
