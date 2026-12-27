package live

import (
	"context"
	"time"

	"github.com/0xauditx/trailglass/internal/budget"
	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/rules"
	"github.com/0xauditx/trailglass/internal/store"
)

type BudgetKind = budget.BudgetKind
type BudgetDenial = budget.BudgetDenial

const (
	BudgetRecords         = budget.BudgetRecords
	BudgetBytes           = budget.BudgetBytes
	BudgetPages           = budget.BudgetPages
	BudgetInflight        = budget.BudgetInflight
	BudgetRequestTooLarge = budget.BudgetRequestTooLarge
)

// Admission pins the mode, rule pack and any outstanding lease until observation.
// Neither the audit stream nor remediation callbacks receive the lease.
type Admission struct {
	Mode     enforce.Mode
	Decision Decision
	Budget   BudgetDenial
	lease    store.BudgetLease
	pack     *rules.Snapshot
}

func (a Admission) ReservedCost() int64         { return a.lease.Reserved }
func (a Admission) HasLease() bool              { return a.lease.ID != "" }
func (a Admission) BudgetWindow() time.Duration { return a.lease.Window }
func (a Admission) Rules() *rules.Snapshot      { return a.pack }

// Decide preserves the original Decide/Observe pairing for callers that
// copy the three private fields. New ingress code carries Admission intact.
func (c *Coordinator) Decide(ctx context.Context, r RequestFacts) Decision {
	return c.Admit(ctx, r).LegacyDecision()
}

type legacyLease struct {
	lease store.BudgetLease
	mode  enforce.Mode
}

// LegacyDecision is used only by the pre-Admission adapters. Their opaque
// field can also hold a string from an unreserved observation. Never
// interpret such a string as a lease or serialize the lease into it.
func (a Admission) LegacyDecision() Decision {
	d := a.Decision
	if a.HasLease() {
		d.ReservedCost, d.BudgetRouteKey, d.BudgetWindow = a.lease.Reserved, legacyLease{a.lease, a.Mode}, a.lease.Window
	}
	return d
}

func (c *Coordinator) Observe(r ResponseFacts) {
	c.ObserveWithRules(r, c.Rules())
}

func (c *Coordinator) ObserveWithRules(r ResponseFacts, pack *rules.Snapshot) {
	a := Admission{pack: pack, Mode: c.mode()}
	if token, ok := r.BudgetRouteKey.(legacyLease); ok && r.ReservedCost > 0 {
		a.lease, a.Mode = token.lease, token.mode
		r.BudgetRouteKey = nil
	}
	c.ObserveAdmission(a, r)
}
