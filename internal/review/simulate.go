package review

import (
	"time"

	"github.com/0xauditx/trailglass/internal/budget"
	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/history"
	"github.com/0xauditx/trailglass/internal/rules"
	"github.com/0xauditx/trailglass/internal/state"
	"github.com/0xauditx/trailglass/internal/store"
)

type Outcome struct {
	Action       enforce.Action
	Warning      bool
	RouteLimited bool
	CrossRoute   bool
}

type block struct {
	route string
	until time.Time
}

type simulation struct {
	total   tally
	windows *state.Cache[*budget.RouteWindow]
	ledger  *store.ReplayLedger
	blocks  map[string]block
}

func newSimulation(impact *Impact) *simulation {
	return &simulation{total: tally{impact: impact}}
}

type clientCounts struct {
	Denials, IdentityBlocks, CrossRouteDenials int
}

// A challenge alone creates an entry with zero denials.
type tally struct {
	impact   *Impact
	affected map[string]clientCounts
}

func (t *tally) newlyDenied(base *tally) int {
	n := 0
	for client, counts := range t.affected {
		if base.affected[client].Denials == 0 && counts.Denials > 0 {
			n++
		}
	}
	return n
}

// Only clients present in the candidate can contribute positive deltas.
// The signed total also includes clients who disappeared entirely.
func (t *tally) regression(base *tally) DenialRegression {
	r := DenialRegression{NetDenials: t.impact.Denials() - base.impact.Denials()}
	for client, after := range t.affected {
		before := base.affected[client]
		d := max(after.Denials-before.Denials, 0)
		i := max(after.IdentityBlocks-before.IdentityBlocks, 0)
		x := max(after.CrossRouteDenials-before.CrossRouteDenials, 0)
		if d > 0 || i > 0 || x > 0 {
			r.RegressedPairs++
			r.IncreasedDenials += d
			r.IncreasedIdentityBlocks += i
			r.IncreasedCrossRouteDenials += x
		}
	}
	return r
}

func (s *simulation) reset(limit int) {
	s.ledger = store.NewReplayLedger()
	s.blocks = map[string]block{}
	s.windows = state.NewCache(limit, 1, func(state.Key, *budget.RouteWindow, state.Removal) {})
}

// An admission pins its policy across segment rotation and rule reloads.
type admission struct {
	policy   rules.ExfilBudget
	ttl      time.Duration
	limits   rules.Limits
	metered  bool
	decision budget.Decision
	denial   budget.BudgetDenial
	cross    bool
	lease    store.BudgetLease
	settled  int64
}

func (s *simulation) apply(a *admission, r *history.Request, now time.Time, reason string) {
	a.decision = r.Resolve(a.policy, enforce.ModeEnforce, reason, a.ttl)
	if a.decision.TTL > 0 {
		s.blocks[r.Client] = block{r.RouteID, now.Add(a.decision.TTL)}
	}
}

func (s *simulation) evaluate(a *admission, r *history.Request, now time.Time, f budget.Facts, records int, observed int64) (string, budget.Signal) {
	k := state.Key{Tenant: "review", ID: r.Client + r.RouteID}
	s.windows.Advance(now)
	return budget.Evaluate(s.windows, k, f, a.limits, a.policy, now, records, a.settled, observed)
}

func (s *simulation) admit(r *history.Request, e rules.ExfilBudget, ttl time.Duration, now time.Time) admission {
	a := admission{policy: e, ttl: ttl}
	// As on the edge, a preexisting identity restriction precedes exemptions.
	if b := s.blocks[r.Client]; now.Before(b.until) {
		a.decision = budget.Decision{Action: enforce.ActionBlock, Would: enforce.ActionBlock}
		a.cross = b.route != r.RouteID
		return a
	}
	if r.Exempt {
		a.decision = budget.Decision{Action: enforce.ActionAllow, Would: enforce.ActionAllow}
		return a
	}
	if r.RouteAllowanceApplied && e.BlockScope == "route" {
		s.apply(&a, r, now, r.GraphQLReason(e))
		return a
	}
	prefix, l := budget.EffectiveLimitsForRoute(r.Route, e)
	a.limits = l
	a.metered = r.Ledger && r.Metered(prefix)
	reason, signal := s.evaluate(&a, r, now, r.Facts, 0, 0)
	a.denial = signal.BudgetDenial
	s.apply(&a, r, now, reason)
	return a
}

func (s *simulation) reserve(a *admission, r *history.Request, now time.Time, id string) error {
	if !a.metered || !a.decision.CheckLedger(a.denial) {
		return nil
	}
	q := r.Reservation(a.policy, a.limits, "review", r.Client, r.RouteID, a.decision.Action == enforce.ActionBlock)
	g, err := s.ledger.Reserve(now, q, id)
	if err != nil {
		return err
	}
	reason, _ := r.AfterReserve(a.policy, a.limits, q, g, a.decision, &a.denial)
	if reason != "" {
		s.apply(a, r, now, reason)
	}
	if g.Allowed {
		if a.decision.Action == enforce.ActionChallenge {
			_, err = s.ledger.Settle(now, g.Lease, 0)
			return err
		}
		a.lease = g.Lease
	}
	return nil
}

func (t *tally) count(client string, outcome Outcome) {
	m := t.impact
	m.Requests++
	counts := t.affected[client]
	switch outcome.Action {
	case enforce.ActionAllow:
		m.Allowed++
		if outcome.Warning {
			m.Warnings++
		}
	case enforce.ActionChallenge:
		m.Challenged++
	case enforce.ActionBlock:
		counts.Denials++
		if outcome.RouteLimited {
			m.RouteLimited++
		} else {
			m.IdentityBlocked++
			counts.IdentityBlocks++
			if outcome.CrossRoute {
				m.CrossRouteDenials++
				counts.CrossRouteDenials++
			}
		}
	}
	if outcome.Action != enforce.ActionAllow {
		if t.affected == nil {
			t.affected = make(map[string]clientCounts)
		}
		t.affected[client] = counts
		m.AffectedIdentities = len(t.affected)
	}
}

func (s *simulation) settle(a *admission, now time.Time, records int) error {
	if a.lease.ID == "" || a.decision.Action != enforce.ActionAllow {
		return nil
	}
	n, err := s.ledger.Settle(now, a.lease, int64(records))
	a.settled = n
	return err
}

func (s *simulation) observe(a *admission, r *history.Request, now time.Time, v *history.Response, route *Impact) Delivery {
	if a.decision.Action != enforce.ActionAllow || v.Status == 0 {
		return Delivery{}
	}
	delivered := Delivery{int64(v.Records), v.Bytes}
	s.total.impact.Records += delivered.Records
	s.total.impact.Bytes += delivered.Bytes
	route.Records += delivered.Records
	route.Bytes += delivered.Bytes
	if r.Exempt || (r.RouteAllowanceApplied || r.MCPControl) && a.policy.BlockScope == "route" || v.Records == 0 && v.Bytes == 0 && a.settled == 0 {
		return delivered
	}
	reason, _ := s.evaluate(a, r, now, budget.Facts{}, v.Records, v.Bytes)
	ttl, reached := budget.Response(a.policy, reason, v.Status, a.ttl)
	if reached {
		s.total.impact.BudgetReached++
		route.BudgetReached++
	}
	if ttl > 0 && !now.Before(s.blocks[r.Client].until) {
		s.blocks[r.Client] = block{r.RouteID, now.Add(ttl)}
	}
	return delivered
}
