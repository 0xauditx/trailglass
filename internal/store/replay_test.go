package store

import (
	"testing"
	"time"
)

func TestReplayLedgerTransition(t *testing.T) {
	l := NewReplayLedger()
	start := time.Unix(0, 0)
	q := BudgetReservation{Tenant: "t", ScopeKey: "c", RouteKey: "r", Cost: 3, Limit: 8, MaxInflight: 2, Window: time.Minute}
	reserve := func(at time.Duration, id string) BudgetGrant {
		t.Helper()
		g, err := l.Reserve(start.Add(at), q, id)
		if err != nil {
			t.Fatal(err)
		}
		return g
	}
	settle := func(at time.Duration, g BudgetGrant, n, want int64) {
		t.Helper()
		got, err := l.Settle(start.Add(at), g.Lease, n)
		if err != nil || got != want {
			t.Fatalf("settled=%d want %d: %v", got, want, err)
		}
	}
	q.CheckOnly = true
	if g := reserve(0, "check"); g.Allowed || g.Lease.ID != "" || len(l.state.budgets) != 0 {
		t.Fatal("check allocated a window")
	}
	q.CheckOnly = false
	a, b := reserve(0, "a"), reserve(time.Second, "b")
	if !a.Allowed || !b.Allowed || b.Used != 6 || b.Inflight != 2 {
		t.Fatal("missing pending costs")
	}
	settle(2*time.Second, a, 1, 1)
	settle(3*time.Second, a, 8, 1)
	q.CheckOnly = true
	if g := reserve(4*time.Second, "c"); g.Used != 4 || g.Inflight != 1 || g.Allowed {
		t.Fatal("pending/settled accounting")
	}
	q.CheckOnly = false
	c := reserve(time.Minute, "d")
	if c.Used != 3 || c.Lease.WindowID == a.Lease.WindowID {
		t.Fatal("no rollover")
	}
	settle(61*time.Second, b, 5, 6)
	settle(62*time.Second, c, 2, 2)
	settle(2*time.Minute, b, 5, 0)
}
