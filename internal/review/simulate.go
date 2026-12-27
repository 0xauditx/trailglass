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
	impact           *Impact
	windows          *state.Cache[*budget.RouteWindow]
	ledger           *store.ReplayLedger
	blocks           map[string]block
	affected, denied map[string]bool
}

func newSimulation(impact *Impact) *simulation {
	return &simulation{impact: impact, affected: map[string]bool{}, denied: map[string]bool{}}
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

func (s *simulation) count(a *admission, r *history.Request) Outcome {
	outcome := Outcome{Action: a.decision.Action, Warning: a.decision.Warning, RouteLimited: a.denial.Kind != "", CrossRoute: a.cross}
	m := s.impact
	m.Requests++
	switch outcome.Action {
	case enforce.ActionAllow:
		m.Allowed++
		if outcome.Warning {
			m.Warnings++
		}
	case enforce.ActionChallenge:
		m.Challenged++
	case enforce.ActionBlock:
		s.denied[r.Client] = true
		if outcome.RouteLimited {
			m.RouteLimited++
		} else {
			m.IdentityBlocked++
			if outcome.CrossRoute {
				m.CrossRouteDenials++
			}
		}
	}
	if outcome.Action != enforce.ActionAllow {
		s.affected[r.Client] = true
		m.AffectedIdentities = len(s.affected)
	}
	return outcome
}

func (s *simulation) settle(a *admission, now time.Time, records int) error {
	if a.lease.ID == "" || a.decision.Action != enforce.ActionAllow {
		return nil
	}
	n, err := s.ledger.Settle(now, a.lease, int64(records))
	a.settled = n
	return err
}

func (s *simulation) observe(a *admission, r *history.Request, now time.Time, v *history.Response) Delivery {
	if a.decision.Action != enforce.ActionAllow || v.Status == 0 {
		return Delivery{}
	}
	delivered := Delivery{int64(v.Records), v.Bytes}
	s.impact.Records += int64(v.Records)
	s.impact.Bytes += v.Bytes
	if r.Exempt || v.Records == 0 && v.Bytes == 0 && a.settled == 0 {
		return delivered
	}
	reason, _ := s.evaluate(a, r, now, budget.Facts{}, v.Records, v.Bytes)
	ttl, reached := budget.Response(a.policy, reason, v.Status, a.ttl)
	if reached {
		s.impact.BudgetReached++
	}
	if ttl > 0 && !now.Before(s.blocks[r.Client].until) {
		s.blocks[r.Client] = block{r.RouteID, now.Add(ttl)}
	}
	return delivered
}
