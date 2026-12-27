package live

import (
	"context"
	"testing"
	"time"

	"github.com/0xauditx/trailglass/internal/evidence"
	"github.com/0xauditx/trailglass/internal/store"
)

func budgetResponse(t *testing.T, c *Coordinator) ResponseFacts {
	t.Helper()
	r := RequestFacts{Tenant: "t", SessionRef: "reader", RouteTemplate: "/api/export", Method: "GET", PageSize: 50}
	ctx, cancel := context.WithCancel(t.Context())
	d := c.Decide(ctx, r)
	cancel()
	if d.ReservedCost != 50 || d.Degraded {
		t.Fatal("expected admission", d)
	}
	if got := c.Snapshot().RecentDecisions; len(got) != 1 || got[0].BudgetRouteKey == d.BudgetRouteKey {
		t.Fatal("settlement token retained in decision audit")
	}
	f := r.Response()
	f.ReservedCost, f.BudgetRouteKey, f.BudgetWindow = d.ReservedCost, d.BudgetRouteKey, d.BudgetWindow
	f.Status, f.RecordCount = 200, 3
	return f
}

func TestBudgetSettlementWithFullShard(t *testing.T) {
	db := store.NewMemory(16)
	t.Cleanup(func() { db.Close() })
	c := create(t, Options{Budgets: db, QueueSize: 1, Timeout: time.Second})
	f := budgetResponse(t, c)
	// Hold the owner on its reply and fill the only remaining queue slot.
	shard := c.shard(f.Tenant)
	hold := make(chan map[string]profileCounts)
	shard <- job{profile: hold}
	defer func() { <-hold }()
	shard <- job{profile: make(chan map[string]profileCounts, 1)}
	c.Observe(f)
	f.RecordCount = 99
	c.Observe(f)
	if c.dropped.Load() != 2 || c.settlementErrors.Load() != 0 {
		t.Fatal("expected two dropped observations and successful accounting")
	}
	// Admit one more request with exactly one slot and three records left.
	g, err := db.Reserve(t.Context(), store.BudgetReservation{
		Tenant: f.Tenant, ScopeKey: "session." + f.SessionRef, RouteKey: evidence.ID(f.RouteTemplate),
		Window: f.BudgetWindow, Cost: 1, Limit: 4, MaxInflight: 1,
	})
	if err != nil || !g.Allowed || g.Used != 4 || g.Inflight != 1 {
		t.Fatal("lost or repeated adjustment", g, err)
	}
}

type stalledBudget struct{ *store.Memory }

func (s stalledBudget) SettleBudget(ctx context.Context, lease store.BudgetLease, actual int64) (store.Settlement, error) {
	select {
	case <-ctx.Done():
		return store.Settlement{}, ctx.Err()
	case <-time.After(time.Second):
		return store.Settlement{Outcome: store.SettlementApplied}, nil
	}
}

func TestSettlementDeadlineAndMetrics(t *testing.T) {
	db := stalledBudget{store.NewMemory(16)}
	t.Cleanup(func() { db.Close() })
	c := create(t, Options{Budgets: db, Timeout: 2 * time.Second})
	f := budgetResponse(t, c)
	start := time.Now()
	c.Observe(f)
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatal("settlement blocked response", elapsed)
	}
	s := c.Snapshot()
	if s.Counters["store_errors"] != 1 || s.Counters["d10_settlement_errors"] != 1 || s.Counters["d10_records_inspected"] != 3 {
		t.Fatal("lost error or telemetry", s.Counters)
	}
}
