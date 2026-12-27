package live

import (
	"crypto/rand"

	"github.com/0xauditx/trailglass/internal/enforce"
)

type responseAction struct {
	decision Decision
	network  string
}

func (c *Coordinator) notify(d Decision, network string) {
	if c.opt.OnAction == nil {
		return
	}
	c.opt.OnAction(d.Clone())
	if !c.opt.NetworkRemediation || d.Degraded || d.Action != enforce.ActionBlock || d.Scope != enforce.FingerprintNet || network == "" || len(d.ReasonCodes) == 0 {
		return
	}
	switch d.ReasonCodes[0] {
	case enforce.PathSweepBlock, enforce.DeniedSweep, enforce.HoneySubmit:
		d.Scope, d.TargetRef, d.DecisionID = enforce.Network, network, "d_"+rand.Text()
		c.opt.OnAction(d.Clone())
	}
}

// A callback may itself take a snapshot. Never wait for it on a shard.
func (c *Coordinator) dispatchActions() {
	defer close(c.actionsDone)
	for a := range c.actions {
		c.notify(a.decision, a.network)
	}
}

func (w *worker) responseBlock(client RequestFacts, reason string, unit BudgetKind) {
	c := w.c
	d := c.base(client)
	if client.admittedMode != enforce.ModeEnforce || d.Mode != enforce.ModeEnforce || c.blocks.IsBlocked(client.target()) {
		return
	}
	ttl := c.opt.Engine.PlanTTL.Std()
	ok, added := c.blocks.AddDetectedWithState(client.target(), ttl, reason)
	if !ok {
		c.overflow.Add(1)
	}
	if !added {
		return
	}
	basis(&d, client, reason)
	d.ExpiresAt = d.DecidedAt.Add(ttl)
	if reason == enforce.ExfilBlock {
		d.BudgetScope, d.BudgetUnit = "identity", string(unit)
		setBudgetOutcome(&d, BudgetDenial{})
		c.budgetDecision(&client, &d)
	}
	c.audit.Add(d)
	if c.actions != nil {
		select {
		case c.actions <- responseAction{d, client.NetworkRef}:
		default:
			c.actionDrops.Add(1)
		}
	}
}
