package budget

import (
	"time"

	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/rules"
	"github.com/0xauditx/trailglass/internal/store"
)

type Decision struct {
	Action, Would enforce.Action
	Warning       bool
	TTL           time.Duration
}

func (r Facts) Resolve(e rules.ExfilBudget, mode enforce.Mode, reason string, planTTL time.Duration) Decision {
	action, would := enforce.Resolve(mode, reason, r.Eligible, r.PoWPassed)
	d := Decision{Action: action, Would: would}
	switch {
	case reason == enforce.ExfilChallenge && r.Advisory(e):
		d.Action, d.Would, d.Warning = enforce.ActionAllow, enforce.ActionAllow, true
	case reason == enforce.GraphQLBlock || reason == enforce.ExfilBlock && e.BlockScope == "identity":
		d.TTL = planTTL
	}
	return d
}

func (d Decision) CheckLedger(denial BudgetDenial) bool {
	return d.Action == enforce.ActionAllow || denial.Kind != "" && denial.Kind != BudgetRequestTooLarge
}

func (r Facts) Metered(prefix string) bool {
	// Route overrides can also match MCP control messages. Only exports
	// should acquire a lease, including when replaying a changed override.
	if r.MCPExport || r.MCPNonExport {
		return r.Method == "POST" && r.MCPExport
	}
	return (r.Method == "GET" || r.Method == "POST") && (r.API || prefix != "")
}

func (r Facts) Reservation(e rules.ExfilBudget, l rules.Limits, tenant, scope, route string, checkOnly bool) store.BudgetReservation {
	return store.BudgetReservation{Tenant: tenant, ScopeKey: scope, RouteKey: route,
		Window: time.Duration(e.Window), Limit: int64(l.BlockRecords), Cost: int64(max(1, r.PageSize)),
		MaxInflight: e.MaxInflightPerScope, CheckOnly: checkOnly}
}

// AfterReserve combines concurrent reservations with the local decision. A
// challenge on a successful grant must be settled immediately with zero cost.
func (r Facts) AfterReserve(e rules.ExfilBudget, l rules.Limits, q store.BudgetReservation, grant store.BudgetGrant, d Decision, denial *BudgetDenial) (string, BudgetKind) {
	if grant.Allowed {
		// Only a sole outstanding lease can prove the prior usage was settled.
		if grant.Inflight == 1 && grant.Used-q.Cost >= int64(l.ChallengeRecords) && d.Would == enforce.ActionAllow && !d.Warning {
			return enforce.ExfilChallenge, ""
		}
		return "", ""
	}
	if q.CheckOnly && grant.Reason == "" || d.Would == enforce.ActionBlock && denial.Kind == "" {
		return "", ""
	}
	kind := BudgetRecords
	switch grant.Reason {
	case store.DeniedInflight:
		kind = BudgetInflight
	case store.DeniedRequestTooLarge:
		kind = BudgetRequestTooLarge
	}
	if e.BlockScope == "route" {
		denial.Include(kind, grant.RetryAfter)
		if q.CheckOnly {
			return "", ""
		}
		return enforce.ExfilBlock, ""
	}
	// Never turn a solved challenge into admission without a slot.
	if grant.Used >= q.Limit || q.Cost > q.Limit-grant.Used || r.PoWPassed || !r.Eligible || r.Advisory(e) {
		return enforce.ExfilBlock, kind
	}
	return enforce.ExfilChallenge, kind
}

// Response reports a persistent restriction or a delivered response that
// reached a route threshold. Neither is a denial of this response.
func Response(e rules.ExfilBudget, reason string, status int, planTTL time.Duration) (time.Duration, bool) {
	if reason != enforce.ExfilBlock {
		return 0, false
	}
	if e.BlockScope == "route" {
		return 0, status >= 200 && status < 300
	}
	return planTTL, false
}
