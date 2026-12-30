package live

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/rules"
	"github.com/0xauditx/trailglass/internal/state"
	"github.com/0xauditx/trailglass/internal/store"
	embedded "github.com/0xauditx/trailglass/rules"
)

func routeRules(t *testing.T) *rules.Snapshot {
	t.Helper()
	b, err := embedded.Builtin.ReadFile("behaviors.json")
	if err != nil {
		t.Fatal(err)
	}
	data := strings.NewReplacer(
		`"d10_exfil_budget": {`, `"d10_exfil_budget": {"block_scope":"route","api_warning":"observe","challenge_bytes":1000,"block_bytes":2000,`,
		`"max_inflight_per_scope": 8`, `"max_inflight_per_scope": 1`,
	).Replace(string(b))
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "behaviors.json"), []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	p, err := rules.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRouteSlidingDenials(t *testing.T) {
	w := worker{routes: state.NewCache(16, 1, func(state.Key, *routeWindow, state.Removal) {})}
	e := routeRules(t).DetectorRules().ExfilBudget
	e.BlockPages = 3
	e.ChallengePages = 2
	f := RequestFacts{Tenant: "t", SessionRef: "reader", RouteTemplate: "/api/items"}
	base := time.Now()
	check := func(at time.Duration, step string, records int, bytes int64, kind BudgetKind, wait time.Duration) {
		t.Helper()
		f.PaginationStep = step
		reason, d := w.exfil(f, records, 0, bytes, base.Add(at), e)
		if (reason == enforce.ExfilBlock) != (kind != "") || d.Kind != kind || d.RetryAfter != wait || (kind != "") != (d.Scope == "route") {
			t.Fatal(at, reason, d)
		}
	}
	check(0, "1", 0, 0, "", 0)
	check(5*time.Second, "2", 0, 0, "", 0)
	check(10*time.Second, "3", 0, 0, BudgetPages, 50*time.Second)
	check(55*time.Second, "1", 0, 0, BudgetPages, 5*time.Second)
	check(59*time.Second, "4", 0, 0, BudgetPages, time.Second)
	check(60*time.Second, "3", 0, 0, "", 0)
	f.RouteTemplate = "/api/records"
	check(0, "", 300, 0, "", 0)
	check(15*time.Second, "", 200, 1000, BudgetRecords, 45*time.Second)
	check(20*time.Second, "", 0, 1000, BudgetBytes, 55*time.Second)
	check(64*time.Second, "", 0, 0, BudgetBytes, 11*time.Second)
	check(75*time.Second, "", 0, 0, "", 0)
}

func TestRouteAdmissionAndRollback(t *testing.T) {
	db := store.NewMemory(16)
	t.Cleanup(func() { db.Close() })
	pack := routeRules(t)
	o := Options{Mode: enforce.ModeEnforce, Rules: pack, Budgets: db, Timeout: time.Second}
	c, peer := create(t, o), create(t, o)
	r := RequestFacts{Tenant: "t", CredentialRef: "cred_a", Method: "GET", RouteTemplate: "/api/items", IsChallengeEligible: true}
	ctx, cancel := context.WithCancel(t.Context())
	a := c.Admit(ctx, r)
	cancel()
	if !a.HasLease() || a.Rules() != pack || a.BudgetWindow() != time.Minute || a.Decision.ReservedCost != 0 || a.Budget.Kind != "" {
		t.Fatal("invalid admission")
	}
	deny := func(kind BudgetKind, wait time.Duration) {
		t.Helper()
		got := peer.Admit(t.Context(), r)
		if got.HasLease() || got.Decision.Action != enforce.ActionBlock || got.Decision.WouldAction != enforce.ActionBlock || !got.Decision.ExpiresAt.IsZero() || got.Budget != (BudgetDenial{Kind: kind, RetryAfter: wait, Scope: "route"}) {
			t.Fatal("incorrect denial", got.Budget, got.Decision)
		}
	}
	deny(BudgetInflight, time.Second)
	f := r.Response()
	f.Status, f.RecordCount = 200, 250
	c.ObserveAdmission(a, f)
	r.BrowserNavigation = true
	for range 3 {
		challenge := peer.Admit(t.Context(), r)
		if challenge.HasLease() || challenge.Decision.Action != enforce.ActionChallenge || challenge.Budget.Kind != "" {
			t.Fatal("shared warning leaked slot")
		}
	}
	r.BrowserNavigation = false
	warn := peer.Admit(t.Context(), r)
	if warn.Decision.Action != enforce.ActionAllow || !warn.HasLease() || warn.Decision.ReasonCodes[0] != enforce.ExfilChallenge {
		t.Fatal("advisory shared warning not admitted")
	}
	peer.ObserveAdmission(warn, f)
	deny(BudgetRecords, time.Minute)
	r.PageSize = 501
	deny(BudgetRequestTooLarge, 0)
	r.PageSize = 0
	r.RouteTemplate = "/api/bytes"
	f = r.Response()
	f.Status, f.BytesObserved = 200, 2000
	peer.Observe(f)
	deny(BudgetBytes, time.Minute)
	a = c.Admit(t.Context(), r)
	if !a.HasLease() {
		t.Fatal("local denial consumed shared slot")
	}
	c.ObserveAdmission(a, r.Response())
	if m := peer.MetricsSnapshot(); m.ActiveBlocks != 0 || m.D10SettlementErrors != 0 || m.Degraded != 0 {
		t.Fatal(m)
	}
	r.GraphQLAliases = 31
	g := peer.Admit(t.Context(), r)
	if g.Budget.Kind != "" || g.Decision.ReasonCodes[0] != enforce.GraphQLBlock || g.Decision.ExpiresAt.IsZero() || peer.MetricsSnapshot().ActiveBlocks != 1 {
		t.Fatal("GraphQL policy lost identity scope")
	}
}

func TestObserveWarningPriority(t *testing.T) {
	c := create(t, Options{Mode: enforce.ModeEnforce, Rules: routeRules(t), Timeout: time.Second})
	for _, detector := range []string{"D08", "D09", "D11"} {
		r := RequestFacts{Tenant: "t", SessionRef: detector, NetworkRef: detector, Method: "GET", RouteTemplate: "/api/export", IsChallengeEligible: true}
		f := r.Response()
		f.Status, f.RecordCount = 200, 250
		c.Observe(f)
		switch detector {
		case "D08":
			for i := 1; i < 25; i++ {
				f = r.Response()
				f.PathHash, f.Status = uint64(i), 404
				c.Observe(f)
			}
			r.PathHash = 25
		case "D09":
			r.ToolFamily = "browser_chrome"
			c.Admit(t.Context(), r)
			r.ToolFamily = "scanner_nuclei"
		case "D11":
			r.MCPDetected, r.MCPToolCalls = true, 30
		}
		if a := c.Admit(t.Context(), r); a.Decision.DetectorID != detector || a.Decision.Action != enforce.ActionChallenge {
			t.Fatal(detector, a.Decision)
		}
	}
}

type checkedBudget struct {
	*store.Memory
	wait time.Duration
}

func (b checkedBudget) Reserve(_ context.Context, q store.BudgetReservation) (store.BudgetGrant, error) {
	if !q.CheckOnly {
		return store.BudgetGrant{}, store.ErrInvalid
	}
	return store.BudgetGrant{Reason: store.DeniedBudget, RetryAfter: b.wait}, nil
}

func TestCombinedBudgetWait(t *testing.T) {
	for _, tc := range []struct {
		remote, local time.Duration
		kind          BudgetKind
		want          time.Duration
	}{
		{time.Second, 3100 * time.Millisecond, BudgetBytes, 4 * time.Second},
		{59001 * time.Millisecond, 10 * time.Second, BudgetRecords, time.Minute},
	} {
		db := checkedBudget{store.NewMemory(1), tc.remote}
		t.Cleanup(func() { db.Close() })
		c := create(t, Options{Mode: enforce.ModeEnforce, Rules: routeRules(t), Budgets: db, Timeout: time.Second})
		r := RequestFacts{Tenant: "t", SessionRef: "reader", Method: "GET", RouteTemplate: "/api/export", pack: c.Rules()}
		a := Admission{Decision: Decision{Action: enforce.ActionBlock, WouldAction: enforce.ActionBlock}}
		a.Budget.Include(BudgetBytes, tc.local)
		c.reserve(t.Context(), r, &a)
		if a.Decision.Degraded || a.Budget.RetryAfter != tc.want || a.Budget.Kind != tc.kind {
			t.Fatal(a.Budget)
		}
	}
}

func TestResponseBlockRequiresBothModes(t *testing.T) {
	for _, tc := range []struct{ from, to enforce.Mode }{
		{enforce.ModeShadow, enforce.ModeEnforce},
		{enforce.ModeChallenge, enforce.ModeEnforce},
		{enforce.ModeEnforce, enforce.ModeShadow},
		{enforce.ModeEnforce, enforce.ModeChallenge},
	} {
		t.Run(string(tc.from)+"-"+string(tc.to), func(t *testing.T) {
			db := store.NewMemory(8)
			t.Cleanup(func() { db.Close() })
			blocks := 0
			c := create(t, Options{Mode: tc.from, Timeout: time.Second, Budgets: db, OnAction: func(d Decision) {
				if d.Action == enforce.ActionBlock {
					blocks++
				}
			}})
			f := RequestFacts{Tenant: "t", SessionRef: "reader", Method: "GET", RouteTemplate: "/api/export", PageSize: 500}
			a := c.Admit(t.Context(), f)
			if !a.HasLease() || a.Mode != tc.from || !c.SetMode(tc.to) {
				t.Fatal("admission", a.Decision)
			}
			r := f.Response()
			r.Status, r.RecordCount = 200, 500
			c.ObserveAdmission(a, r)
			s, p := c.Snapshot(), c.Profile()
			c.Close()
			if len(s.ActiveBlocks) != 0 || blocks != 0 || len(s.RecentDecisions) != 1 || s.Counters["d10_exfil_blocks"] != 0 || s.Counters["d10_settlement_errors"] != 0 || len(p.Routes) != 1 || p.Routes[0].MaxRecords != 500 {
				t.Fatal("delayed settlement gained enforcement authority or lost observation", s.Counters, blocks, p)
			}
		})
	}
}

func TestEffectiveLimitsForNormalizedRoute(t *testing.T) {
	e := rules.ExfilBudget{Limits: rules.Limits{BlockRecords: 100}, RouteOverrides: []rules.RouteOverride{
		{PathPrefix: "/api/teams/{team}/", Limits: rules.Limits{BlockRecords: 2}},
		{PathPrefix: "/api/", Limits: rules.Limits{BlockRecords: 10}},
	}}
	if prefix, l := EffectiveLimitsForRoute("/api/teams/{team}/files", e); prefix != "/api/teams/{team}/" || l.BlockRecords != 2 {
		t.Fatal("lost the longest explicit prefix")
	}
	if prefix, l := EffectiveLimitsForRoute("/other", e); prefix != "" || l != e.Limits {
		t.Fatal("lost default limits")
	}
}

func TestD11WarningWithSharedD10Budget(t *testing.T) {
	db := store.NewMemory(16)
	t.Cleanup(func() { db.Close() })
	opts := Options{Mode: enforce.ModeEnforce, Rules: routeRules(t), Budgets: db, Timeout: time.Second}
	c, peer := create(t, opts), create(t, opts)
	r := mcpRequest(t, c, "reader", `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"read"}}`)
	r.MCPEnumCalls = 6
	first := c.Admit(t.Context(), r)
	if !first.HasLease() || first.Decision.Outcome != "warning_only" || first.Decision.DetectorID != "D11" {
		t.Fatal(first.Decision)
	}
	f := r.Response()
	f.Status, f.RecordCount = 200, 250
	c.ObserveAdmission(first, f)
	for _, co := range []*Coordinator{c, peer} {
		a := co.Admit(t.Context(), r)
		if a.HasLease() || a.Decision.DetectorID != "D11" || a.Decision.Action != enforce.ActionChallenge || a.Decision.Outcome != "" {
			t.Fatal(a.Decision)
		}
	}
	r.PageSize = 251
	a := peer.Admit(t.Context(), r)
	if a.HasLease() || a.Decision.DetectorID != "D10" || a.Decision.Outcome != "route_limited" || a.Budget.Kind != BudgetRecords {
		t.Fatal(a.Decision, a.Budget)
	}
}
