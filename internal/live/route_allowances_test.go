package live

import (
	"strconv"
	"testing"
	"time"

	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/evidence"
	"github.com/0xauditx/trailglass/internal/rules"
	"github.com/0xauditx/trailglass/internal/store"
)

func allowanceFor(t *testing.T, c *Coordinator, f RequestFacts) RouteAllowance {
	t.Helper()
	r := f.Response()
	r.Status, r.RecordCount = 200, 500
	c.Observe(r)
	b := observedBudgets(c)
	if len(b.Rows) != 1 || !b.Rows[0].CanAllow {
		t.Fatal(b)
	}
	a, err := c.CreateRouteAllowance(f.Tenant, b.RulesHash, b.Rows[0].ClientRef, f.RouteTemplate, "incident_review", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestRouteAllowancePinnedObservation(t *testing.T) {
	for _, end := range []string{"revoke", "expire", "reload"} {
		t.Run(end, func(t *testing.T) {
			db := store.NewMemory(16)
			t.Cleanup(func() { db.Close() })
			o := Options{Rules: routeRules(t), Mode: enforce.ModeEnforce, Budgets: db, Timeout: time.Second}
			c, peer := create(t, o), create(t, o)
			c.EnableBudgetView()
			f := RequestFacts{Tenant: "t", CredentialRef: "cred_reader", Method: "GET", RouteTemplate: "/api/export"}
			pre := c.Admit(t.Context(), f)
			if !pre.HasLease() {
				t.Fatal("missing initial reservation")
			}
			active := allowanceFor(t, c, f)
			a := c.Admit(t.Context(), f)
			d := c.Decide(t.Context(), f)
			if a.HasLease() || a.Decision.Action != enforce.ActionAllow || a.Decision.RouteAllowanceID != active.AllowanceID || d.BudgetRouteKey == nil || d.ReservedCost != 0 || d.RouteAllowanceID != active.AllowanceID {
				t.Fatal("allowance was not pinned")
			}
			if got := peer.Admit(t.Context(), f); got.Budget.Kind != BudgetInflight || got.Decision.RouteAllowanceID != "" {
				t.Fatal("allowance affected another replica")
			}
			r := f.Response()
			r.Status, r.RecordCount = 200, 15
			c.ObserveAdmission(pre, r)
			q := store.BudgetReservation{Tenant: f.Tenant, ScopeKey: f.ScopeKey(), RouteKey: evidence.ID(f.RouteTemplate), Window: time.Minute, Limit: 500, Cost: 1, MaxInflight: 1}
			g, err := db.Reserve(t.Context(), q)
			if err != nil || !g.Allowed || g.Used != 16 || g.Inflight != 1 {
				t.Fatal("settlement changed", g, err)
			}
			c.settleLease(g.Lease, 0)
			switch end {
			case "revoke":
				if _, err := c.RevokeRouteAllowance(f.Tenant, active.AllowanceID); err != nil {
					t.Fatal(err)
				}
			case "expire":
				c.allowances.mu.Lock()
				active.ExpiresAt = time.Now()
				c.allowances.entries[budgetKey{f.target(), f.RouteTemplate}] = active
				c.allowances.mu.Unlock()
				if c.MetricsSnapshot().ActiveRouteAllowances != 0 || c.Admit(t.Context(), f).Budget.Kind != BudgetRecords {
					t.Fatal("expired allowance still active")
				}
				if _, err := c.RevokeRouteAllowance(f.Tenant, active.AllowanceID); err != ErrAllowanceMissing {
					t.Fatal(err)
				}
			case "reload":
				identity, err := rules.Load("")
				if err != nil || !c.SetRules(identity) {
					t.Fatal(err)
				}
				if got := c.Admit(t.Context(), f); got.Decision.RouteAllowanceID != "" || got.Decision.BudgetScope != "identity" || got.Decision.Action != enforce.ActionBlock {
					t.Fatal("allowance applied under identity policy")
				}
			}
			r.RecordCount, r.BytesObserved = 1000, 5000
			c.ObserveAdmission(a, r)
			r.BudgetRouteKey = d.BudgetRouteKey
			c.ObserveWithRules(r, c.Rules())
			b := observedBudgets(c)
			if end != "reload" && (len(b.Rows) != 1 || b.Rows[0].RecordsObserved != 2515 || b.Rows[0].BytesObserved != 10000) {
				t.Fatal("missing allowed traffic", b)
			}
			if p := c.Profile(); len(p.Routes) != 1 || p.Routes[0].MaxRecords != 515 || p.Routes[0].CompleteResponses != 2 {
				t.Fatal("incident affected calibration", p)
			}
			if m := c.MetricsSnapshot(); m.D10SettlementErrors != 0 || m.D10BudgetReached != 2 || m.ExemptionHits != 0 || m.RouteAllowanceHits != 2 {
				t.Fatal("unexpected accounting", m)
			}
		})
	}
}

func TestRouteAllowanceLimitsAndEviction(t *testing.T) {
	c := create(t, Options{Rules: routeRules(t), Mode: enforce.ModeEnforce, Timeout: time.Second})
	c.EnableBudgetView()
	v := c.view.Load()
	now := time.Now().UTC()
	hash := c.Rules().Hash()
	addRow := func(i int, scope enforce.Scope, at time.Time) (budgetKey, string) {
		k := budgetKey{enforce.Target{Tenant: "t", Scope: scope, Ref: "s" + strconv.Itoa(i)}, "/api/items"}
		v.updates <- budgetUpdate{key: k, hash: hash, decision: BudgetDecision{At: at, Mode: enforce.ModeEnforce, Action: enforce.ActionBlock, BudgetScope: "route", BudgetUnit: "records", Outcome: "route_limited", RetryAfterSeconds: 60}}
		return k, evidence.ID(v.salt, "t", string(scope), k.target.Ref)
	}
	for _, scope := range []enforce.Scope{enforce.Network, enforce.HoneyKey, enforce.FingerprintNet} {
		k, client := addRow(0, scope, now.Add(-time.Second))
		if _, err := c.CreateRouteAllowance("t", hash, client, k.route, "incident", time.Minute); err != ErrAllowanceInvalid {
			t.Fatal(scope, err)
		}
	}
	stale, client := addRow(-1, enforce.Session, now.Add(-2*time.Minute))
	if _, err := c.CreateRouteAllowance("t", hash, client, stale.route, "incident", time.Minute); err != ErrAllowanceMissing {
		t.Fatal(err)
	}
	var first budgetKey
	var id string
	for i := range allowanceCapacity + 1 {
		k, ref := addRow(i, enforce.Session, now.Add(time.Duration(i)*time.Microsecond))
		a, err := c.CreateRouteAllowance("t", hash, ref, k.route, "incident", 24*time.Hour)
		if i == allowanceCapacity {
			if err != ErrAllowanceFull {
				t.Fatal("capacity", err)
			}
		} else if err != nil {
			t.Fatal(i, err)
		}
		if i == 0 {
			first, id = k, a.AllowanceID
		}
	}
	if c.allowances.lookup(first) != id || c.MetricsSnapshot().ActiveRouteAllowances != 256 {
		t.Fatal("active allowance evicted")
	}
	b := c.FilteredBudgets("t", "allowed")
	if len(b.Rows) != 256 || b.Limited {
		t.Fatal("truncated allowances")
	}
	found := false
	for _, row := range b.Rows {
		if row.AllowanceID == id {
			found = row.NoRecentObservations && row.LastDecision == nil
		}
	}
	if !found {
		t.Fatal("missing synthetic row for evicted allowance")
	}
	if _, err := c.RevokeRouteAllowance("t", id); err != nil {
		t.Fatal(err)
	}
}

func TestBudgetLimitStateAndFilters(t *testing.T) {
	now := time.Now().UTC()
	v := budgetView{policy: rules.ExfilBudget{Window: rules.Window(time.Minute), BlockScope: "route"}, rows: make(map[budgetKey]*budgetWindow)}
	key := budgetKey{enforce.Target{Tenant: "t", Ref: "reader", Scope: enforce.Session}, "/api/items"}
	d := BudgetDecision{At: now, Mode: enforce.ModeEnforce, Action: enforce.ActionBlock, BudgetScope: "route", BudgetUnit: "records", Outcome: "route_limited", RetryAfterSeconds: 2}
	v.apply(budgetUpdate{key: key, decision: d})
	for _, tc := range []struct {
		elapsed time.Duration
		state   string
		left    int64
	}{
		{time.Millisecond, "limited", 2}, {time.Second, "limited", 1}, {2 * time.Second, "retry_available", 0},
	} {
		r := v.snapshot(now.Add(tc.elapsed)).Rows[0]
		if r.LimitState != tc.state || r.RetryRemainingSeconds != tc.left || r.CanAllow != (tc.left > 0) || *r.LastDecision != d {
			t.Fatal(r)
		}
	}
	for _, tc := range []struct {
		unit, outcome, state string
		mode                 enforce.Mode
		can                  bool
	}{
		{"inflight", "route_limited", "limited", enforce.ModeEnforce, false},
		{"request_too_large", "route_limited", "request_too_large", enforce.ModeEnforce, false},
		{"records", "budget_reached", "budget_reached", enforce.ModeEnforce, true},
		{"records", "budget_reached", "would_limit", enforce.ModeShadow, false},
		{"records", "would_route_limit", "would_limit", enforce.ModeShadow, false},
	} {
		last := d
		last.BudgetUnit, last.Outcome, last.Mode = tc.unit, tc.outcome, tc.mode
		r := BudgetRow{Scope: enforce.ScopeCredential, LastDecision: &last}
		r.derive(now, "route", RouteAllowance{})
		if r.LimitState != tc.state || r.CanAllow != tc.can {
			t.Fatal(tc, r)
		}
	}
	for i := range 70 {
		k := key
		k.target.Ref = "blocked" + strconv.Itoa(i)
		v.apply(budgetUpdate{key: k, decision: BudgetDecision{At: now.Add(time.Millisecond), Action: enforce.ActionBlock, Outcome: "identity_blocked"}})
	}
	if all := v.snapshot(now); !all.Limited || len(all.Rows) != 64 || all.LimitedRows != 1 || all.Rows[63].LimitState == "limited" {
		t.Fatal("incorrect truncation")
	}
	if limited := v.filtered(now, "t", "limited", nil); limited.Limited || len(limited.Rows) != 1 || !limited.Rows[0].CanAllow {
		t.Fatal("filtered after truncation")
	}
	a := RouteAllowance{AllowanceID: "ra_test", ClientRef: "anon", Scope: enforce.Session, RouteTemplate: key.route, ExpiresAt: now.Add(time.Hour)}
	b := v.filtered(now.Add(time.Minute), "t", "allowed", map[budgetKey]RouteAllowance{key: a})
	if len(b.Rows) != 1 || !b.Rows[0].NoRecentObservations || b.Rows[0].LastDecision != nil || b.Rows[0].AllowanceID != a.AllowanceID || b.Rows[0].LimitState != "temporarily_allowed" {
		t.Fatal(b)
	}
}

func TestRouteAllowanceIndependentDetectors(t *testing.T) {
	pack := routeRules(t)
	for _, id := range []string{"D03", "D05", "D06", "D07", "D08", "D09"} {
		t.Run(id, func(t *testing.T) {
			c := create(t, Options{Rules: pack, Mode: enforce.ModeEnforce, Timeout: time.Second, SweepThreshold: 2})
			c.EnableBudgetView()
			f := RequestFacts{Tenant: "t", SessionRef: "reader", NetworkRef: "shared", RouteTemplate: "/api/items", Method: "GET", IsChallengeEligible: true}
			allowanceFor(t, c, f)
			want := enforce.ActionBlock
			switch id {
			case "D03":
				r := f.Response()
				r.TrustedViolation, r.PolicyViolationRef = true, "policy"
				c.ObserveAdmission(c.Admit(t.Context(), f), r)
			case "D05":
				want = enforce.ActionChallenge
				for _, object := range []string{"a", "b"} {
					f.ObjectID = object
					c.Admit(t.Context(), f)
				}
				f.ObjectID = "c"
			case "D06":
				f.HoneyKeyValid, f.HoneyKeyRef = true, "fixture"
			case "D07":
				want = enforce.ActionAllow
				f.HeaderMismatch = true
			case "D08":
				for i := 1; i <= pack.DetectorRules().PathSweep.BlockPaths; i++ {
					f.PathHash = uint64(i)
					r := f.Response()
					r.Status = 404
					c.ObserveAdmission(c.Admit(t.Context(), f), r)
				}
			case "D09":
				want = enforce.ActionChallenge
				f.ToolFamily = "browser_desktop"
				c.Admit(t.Context(), f)
				f.ToolFamily = "agent_service"
			}
			if got := c.Admit(t.Context(), f).Decision; got.DetectorID != id || got.Action != want || got.Degraded {
				t.Fatal("lost detector", got.DetectorID, got.Action)
			}
		})
	}
}
