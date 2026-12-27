package budget

import (
	"bytes"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/rules"
	"github.com/0xauditx/trailglass/internal/state"
	"github.com/0xauditx/trailglass/internal/store"
)

func TestEffectiveLimitsForRoute(t *testing.T) {
	base := rules.Limits{ChallengeRecords: 5, BlockRecords: 10, ChallengePages: 3, BlockPages: 4}
	api := rules.Limits{ChallengeRecords: 10, BlockRecords: 20, ChallengePages: 4, BlockPages: 5}
	export := rules.Limits{ChallengeRecords: 20, BlockRecords: 40, ChallengePages: 5, BlockPages: 6, ChallengeBytes: 50, BlockBytes: 100}
	e := rules.ExfilBudget{Limits: base, RouteOverrides: []rules.RouteOverride{
		{PathPrefix: "/api/export", Limits: export},
		{PathPrefix: "/api/", Limits: api},
	}}
	for _, tc := range []struct {
		route, prefix string
		want          rules.Limits
	}{
		{"/other/api/export", "", base},
		{"/api/orders", "/api/", api},
		{"/api/export", "/api/export", export},
		{"/api/export/{id}", "/api/export", export},
	} {
		if prefix, got := EffectiveLimitsForRoute(tc.route, e); prefix != tc.prefix || got != tc.want {
			t.Errorf("%s: got %q %+v, want %q %+v", tc.route, prefix, got, tc.prefix, tc.want)
		}
	}
}

func TestAdvisoryAndResolve(t *testing.T) {
	const ttl = 5 * time.Minute
	route := rules.ExfilBudget{BlockScope: "route", APIWarning: "observe"}
	identity := rules.ExfilBudget{BlockScope: "identity", APIWarning: "pow"}
	api := Facts{Method: "GET", API: true, Eligible: true}
	browser := Facts{Method: "GET", BrowserNavigation: true, Eligible: true}
	post := Facts{Method: "POST", BrowserNavigation: true}
	if !api.Advisory(route) || browser.Advisory(route) || !post.Advisory(route) || api.Advisory(identity) {
		t.Fatal("observe only bypasses challenges for non-navigation requests")
	}
	allow := Decision{Action: enforce.ActionAllow, Would: enforce.ActionAllow}
	for _, mode := range []enforce.Mode{enforce.ModeShadow, enforce.ModeChallenge, enforce.ModeEnforce} {
		t.Run(string(mode), func(t *testing.T) {
			challenge := Decision{Action: enforce.ActionChallenge, Would: enforce.ActionChallenge}
			block := Decision{Action: enforce.ActionBlock, Would: enforce.ActionBlock}
			if mode == enforce.ModeShadow {
				challenge.Action = enforce.ActionAllow
			}
			if mode != enforce.ModeEnforce {
				block.Action = enforce.ActionAllow
			}
			restriction := block
			restriction.TTL = ttl
			for _, tc := range []struct {
				facts  Facts
				policy rules.ExfilBudget
				reason string
				want   Decision
			}{
				{api, route, "", allow},
				{api, route, enforce.ExfilChallenge, Decision{Action: enforce.ActionAllow, Would: enforce.ActionAllow, Warning: true}},
				{browser, route, enforce.ExfilChallenge, challenge},
				{api, identity, enforce.ExfilChallenge, challenge},
				{Facts{Eligible: true, PoWPassed: true}, identity, enforce.ExfilChallenge, allow},
				{api, route, enforce.GraphQLAbuse, challenge},
				{api, route, enforce.ExfilBlock, block},
				{api, identity, enforce.ExfilBlock, restriction},
				{api, route, enforce.GraphQLBlock, restriction},
			} {
				if got := tc.facts.Resolve(tc.policy, mode, tc.reason, ttl); got != tc.want {
					t.Errorf("%s %s: got %+v, want %+v", tc.policy.BlockScope, tc.reason, got, tc.want)
				}
			}
		})
	}
}

func TestResponse(t *testing.T) {
	const ttl = 15 * time.Minute
	for _, tc := range []struct {
		scope, reason string
		status        int
		wantTTL       time.Duration
		reached       bool
	}{
		{"identity", enforce.ExfilBlock, 200, ttl, false},
		{"identity", enforce.ExfilChallenge, 200, 0, false},
		{"route", enforce.ExfilChallenge, 200, 0, false},
		{"route", enforce.ExfilBlock, 199, 0, false},
		{"route", enforce.ExfilBlock, 200, 0, true},
		{"route", enforce.ExfilBlock, 299, 0, true},
		{"route", enforce.ExfilBlock, 300, 0, false},
		{"route", enforce.ExfilBlock, 429, 0, false},
	} {
		gotTTL, reached := Response(rules.ExfilBudget{BlockScope: tc.scope}, tc.reason, tc.status, ttl)
		if gotTTL != tc.wantTTL || reached != tc.reached {
			t.Errorf("%+v: got ttl=%v reached=%v", tc, gotTTL, reached)
		}
	}
}

func TestBudgetDenialInclude(t *testing.T) {
	var d BudgetDenial
	for _, tc := range []struct {
		kind BudgetKind
		wait time.Duration
		want BudgetKind
		secs int
	}{
		{BudgetInflight, time.Minute, BudgetInflight, 1},
		{BudgetRecords, -time.Second, BudgetInflight, 1},
		{BudgetRecords, time.Second + 1, BudgetRecords, 2},
		{BudgetBytes, 2 * time.Second, BudgetRecords, 2},
		{BudgetPages, 2500 * time.Millisecond, BudgetPages, 3},
		{BudgetInflight, time.Hour, BudgetPages, 3},
		{BudgetRequestTooLarge, time.Minute, BudgetRequestTooLarge, 0},
		{BudgetBytes, time.Hour, BudgetRequestTooLarge, 0},
	} {
		d.Include(tc.kind, tc.wait)
		want := BudgetDenial{Scope: "route", Kind: tc.want, RetryAfter: time.Duration(tc.secs) * time.Second}
		if d != want {
			t.Fatalf("after %+v: got %+v, want %+v", tc, d, want)
		}
	}
}

func TestEvaluateThresholdsAndRecovery(t *testing.T) {
	limits := rules.Limits{ChallengeRecords: 2, BlockRecords: 3, ChallengePages: 2, BlockPages: 3, ChallengeBytes: 20, BlockBytes: 30}
	start := time.Unix(100, 0)
	key := state.Key{Tenant: "test", ID: "orders"}
	for _, scope := range []string{"route", "identity"} {
		for _, unit := range []BudgetKind{BudgetRecords, BudgetBytes, BudgetPages} {
			t.Run(scope+"/"+string(unit), func(t *testing.T) {
				windows := state.NewCache[*RouteWindow](8, 1, nil)
				e := rules.ExfilBudget{BlockScope: scope, Window: rules.Window(10 * time.Second)}
				check := func(sec int, step, reason string, want Signal) {
					t.Helper()
					var f Facts
					var records int
					var bytes int64
					if step != "" {
						switch unit {
						case BudgetPages:
							f.PaginationStep = step
						case BudgetRecords:
							records = 1
						case BudgetBytes:
							bytes = 10
						}
					}
					now := start.Add(time.Duration(sec) * time.Second)
					got, signal := Evaluate(windows, key, f, limits, e, now, records, 0, bytes)
					if got != reason || signal != want {
						t.Fatalf("second %d: got %q %+v, want %q %+v", sec, got, signal, reason, want)
					}
				}
				warning := Signal{Unit: unit}
				block := Signal{Unit: unit}
				if scope == "route" {
					block = Signal{BudgetDenial: BudgetDenial{Kind: unit, Scope: "route", RetryAfter: 8 * time.Second}}
				}
				check(0, "first", "", Signal{})
				if unit == BudgetPages {
					check(0, "first", "", Signal{})
				}
				check(1, "second", enforce.ExfilChallenge, warning)
				check(2, "third", enforce.ExfilBlock, block)
				if scope == "route" {
					// A denied retry of the oldest page must not extend its lifetime.
					retry := ""
					if unit == BudgetPages {
						retry = "first"
					}
					block.RetryAfter = time.Second
					check(9, retry, enforce.ExfilBlock, block)
				}
				check(10, "", enforce.ExfilChallenge, warning)
				check(11, "", "", Signal{})
				if unit == BudgetPages {
					window, _ := windows.Peek(key)
					if keys := slices.Collect(window.pages.Keys()); !slices.Equal(keys, []string{"third"}) {
						t.Fatalf("pages still active after recovery: %v", keys)
					}
				}
			})
		}
	}
}

func TestEvaluateAdmissionAndGraphQL(t *testing.T) {
	e := rules.ExfilBudget{BlockScope: "route", Window: rules.Window(time.Minute), GraphQLMaxAliases: 3}
	limits := rules.Limits{ChallengeRecords: 3, BlockRecords: 5, ChallengePages: 2, BlockPages: 4}
	large := Signal{BudgetDenial: BudgetDenial{Kind: BudgetRequestTooLarge, Scope: "route"}}
	for _, tc := range []struct {
		name   string
		facts  Facts
		strict bool
		used   int64
		reason string
		signal Signal
	}{
		{"page at limit", Facts{PageSize: 5}, false, 0, "", Signal{}},
		{"oversized", Facts{PageSize: 6}, false, 0, enforce.ExfilBlock, large},
		{"ledger warning", Facts{}, false, 3, enforce.ExfilChallenge, Signal{Unit: BudgetRecords}},
		{"ledger limit", Facts{}, false, 5, enforce.ExfilBlock, Signal{Unit: BudgetRecords}},
		{"aliases at limit", Facts{GraphQLAliases: 3}, false, 0, "", Signal{}},
		{"aliases warning", Facts{GraphQLAliases: 4}, false, 0, enforce.GraphQLAbuse, Signal{}},
		{"aliases at double", Facts{GraphQLAliases: 6}, false, 3, enforce.GraphQLAbuse, Signal{}},
		{"aliases hard block first", Facts{GraphQLAliases: 7, PageSize: 6}, false, 0, enforce.GraphQLBlock, Signal{}},
		{"introspection warning", Facts{GraphQLIntrospection: true}, false, 0, enforce.GraphQLAbuse, Signal{}},
		{"introspection blocked", Facts{GraphQLIntrospection: true}, true, 0, enforce.GraphQLBlock, Signal{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			windows := state.NewCache[*RouteWindow](8, 1, nil)
			e.GraphQLBlockIntrospection = tc.strict
			// Byte metering is disabled. Unmetered requests need no cache entry.
			got, signal := Evaluate(windows, state.Key{}, tc.facts, limits, e, time.Unix(100, 0), 0, tc.used, 100)
			if got != tc.reason || signal != tc.signal || (windows.Len() != 0) != (tc.used > 0) {
				t.Fatalf("got %q %+v, windows=%d", got, signal, windows.Len())
			}
		})
	}
}

func TestReservationAndLedgerChecks(t *testing.T) {
	f := Facts{Method: "GET", API: true}
	e := rules.ExfilBudget{Window: rules.Window(time.Minute), MaxInflightPerScope: 4}
	l := rules.Limits{BlockRecords: 10}
	if !f.Metered("") || !(Facts{Method: "POST"}).Metered("/api") ||
		(Facts{Method: "POST"}).Metered("") || (Facts{Method: "HEAD", API: true}).Metered("/api") {
		t.Fatal("unexpected metering eligibility")
	}
	want := store.BudgetReservation{Tenant: "tenant", ScopeKey: "client", RouteKey: "orders", Window: time.Minute, MaxInflight: 4, Limit: 10, Cost: 1}
	if got := f.Reservation(e, l, "tenant", "client", "orders", false); got != want {
		t.Fatal(got)
	}
	f.PageSize = 5
	want.Cost, want.CheckOnly = 5, true
	if got := f.Reservation(e, l, "tenant", "client", "orders", true); got != want {
		t.Fatal(got)
	}
	block := Decision{Action: enforce.ActionBlock}
	if !(Decision{Action: enforce.ActionAllow}).CheckLedger(BudgetDenial{}) ||
		block.CheckLedger(BudgetDenial{}) || block.CheckLedger(BudgetDenial{Kind: BudgetRequestTooLarge}) ||
		!block.CheckLedger(BudgetDenial{Kind: BudgetBytes}) {
		t.Fatal("unexpected shared ledger check")
	}
}

func TestAfterReserve(t *testing.T) {
	l := rules.Limits{ChallengeRecords: 3, BlockRecords: 5}
	f := Facts{Eligible: true, PageSize: 2}
	route := rules.ExfilBudget{BlockScope: "route", APIWarning: "observe"}
	identity := rules.ExfilBudget{BlockScope: "identity", APIWarning: "pow"}
	q := f.Reservation(route, l, "tenant", "client", "orders", false)
	allow := Decision{Action: enforce.ActionAllow, Would: enforce.ActionAllow}
	for _, tc := range []struct {
		used, inflight int
		warning        bool
		want           string
	}{
		{4, 1, false, ""},
		{5, 1, false, enforce.ExfilChallenge},
		{5, 2, false, ""},
		{5, 1, true, ""},
	} {
		d := allow
		d.Warning = tc.warning
		grant := store.BudgetGrant{Allowed: true, Used: int64(tc.used), Inflight: tc.inflight}
		var denial BudgetDenial
		if got, unit := f.AfterReserve(route, l, q, grant, d, &denial); got != tc.want || unit != "" || denial != (BudgetDenial{}) {
			t.Errorf("grant %+v: got %q %q %+v", tc, got, unit, denial)
		}
	}

	for _, tc := range []struct {
		reason store.BudgetDenialReason
		kind   BudgetKind
		retry  time.Duration
	}{
		{store.DeniedBudget, BudgetRecords, 3 * time.Second},
		{store.DeniedInflight, BudgetInflight, time.Second},
		{store.DeniedRequestTooLarge, BudgetRequestTooLarge, 0},
	} {
		grant := store.BudgetGrant{Reason: tc.reason, RetryAfter: 2500 * time.Millisecond}
		var denial BudgetDenial
		got, unit := f.AfterReserve(route, l, q, grant, allow, &denial)
		if got != enforce.ExfilBlock || unit != "" || denial != (BudgetDenial{Kind: tc.kind, RetryAfter: tc.retry, Scope: "route"}) {
			t.Errorf("route %s: got %q %q %+v", tc.reason, got, unit, denial)
		}
	}

	grant := store.BudgetGrant{Reason: store.DeniedInflight, Used: 3}
	for _, tc := range []struct {
		facts Facts
		used  int64
		want  string
	}{
		{f, 3, enforce.ExfilChallenge},
		{f, 4, enforce.ExfilBlock},
		{Facts{Eligible: true, PoWPassed: true}, 3, enforce.ExfilBlock},
		{Facts{}, 3, enforce.ExfilBlock},
	} {
		grant.Used = tc.used
		var denial BudgetDenial
		got, unit := tc.facts.AfterReserve(identity, l, q, grant, allow, &denial)
		if got != tc.want || unit != BudgetInflight || denial != (BudgetDenial{}) {
			t.Errorf("identity %+v: got %q %q %+v", tc, got, unit, denial)
		}
	}

	// Check-only probes may extend a local denial without issuing a new action.
	q.CheckOnly = true
	block := Decision{Action: enforce.ActionBlock, Would: enforce.ActionBlock}
	denial := BudgetDenial{Scope: "route", Kind: BudgetPages, RetryAfter: time.Second}
	for _, g := range []store.BudgetGrant{{}, {Reason: store.DeniedBudget, RetryAfter: 4 * time.Second}} {
		if reason, unit := f.AfterReserve(route, l, q, g, block, &denial); reason != "" || unit != "" {
			t.Fatal(reason, unit)
		}
	}
	if denial.Kind != BudgetRecords || denial.RetryAfter != 4*time.Second {
		t.Fatal(denial)
	}
}

func TestMCPMeteringFacts(t *testing.T) {
	for _, f := range []Facts{
		{Method: "POST"},
		{Method: "POST", MCPExport: true},
		{Method: "POST", MCPNonExport: true},
	} {
		wire, err := json.Marshal(f)
		if err != nil || bytes.Contains(wire, []byte(`"mcp_export"`)) != f.MCPExport {
			t.Fatal("unexpected export flag", string(wire), err)
		}
		var replay Facts
		if err := json.Unmarshal(wire, &replay); err != nil || replay != f ||
			replay.Metered("") != f.MCPExport || replay.Metered("/mcp") == f.MCPNonExport {
			t.Fatal("route override changed eligibility", replay, err)
		}
	}
}
