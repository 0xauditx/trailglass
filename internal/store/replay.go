package store

import "time"

// ReplayLedger is a single-owner in-memory ledger for deterministic replay.
// The caller supplies a unique ID for each request, including across rollovers.
// No live lease or wall clock is used. The first ID names the new window.
type ReplayLedger struct{ state *Memory }

func NewReplayLedger() *ReplayLedger { return &ReplayLedger{state: NewMemory(0)} }

func (l *ReplayLedger) Reserve(now time.Time, q BudgetReservation, id string) (BudgetGrant, error) {
	if id == "" || !q.valid() {
		return BudgetGrant{}, ErrInvalid
	}
	lease := BudgetLease{ID: id, WindowID: id, Key: q.key(), Window: q.Window, Reserved: q.Cost}
	return l.state.reserveAt(q, now, lease)
}

func (l *ReplayLedger) Settle(now time.Time, lease BudgetLease, actual int64) (int64, error) {
	if !lease.valid() || actual < 0 {
		return 0, ErrInvalid
	}
	result, err := l.state.settleAt(lease, actual, now)
	return result.Used, err
}
