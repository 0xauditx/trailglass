package store

import (
	"context"
	"errors"
	"maps"
	"math"
	"slices"
	"sync"
	"time"

	"github.com/0xauditx/trailglass/internal/enforce"
)

type budget struct {
	Used      int64 // settled plus all outstanding reservations
	Settled   int64
	Inflight  int
	ExpiresAt time.Time // end of admission
	WindowID  string
	Window    time.Duration
	Pending   map[string]int64
	Previous  *budget `json:",omitempty"`
}

// Only windows with unfinished requests need the settlement grace period.
func (b budget) deadline() time.Time {
	if len(b.Pending) != 0 {
		return b.ExpiresAt.Add(b.Window)
	}
	return b.ExpiresAt
}

// Memory has a single admission limit. Never evict an unexpired nonce or
// restriction to accommodate new traffic.
type Memory struct {
	mu           sync.Mutex
	limit        int
	nonces       map[string]time.Time
	restrictions map[restrictionKey]Restriction
	budgets      map[string]budget
	nextSweep    time.Time
	closed       bool
	file         *snapshotFile
	failed       error
}

func NewMemory(maxEntries int) *Memory {
	if maxEntries <= 0 {
		maxEntries = defaultLimit
	}
	return &Memory{limit: maxEntries, nonces: make(map[string]time.Time), restrictions: make(map[restrictionKey]Restriction), budgets: make(map[string]budget)}
}

func (m *Memory) check(ctx context.Context) error {
	if m.closed {
		return ErrClosed
	}
	if m.failed != nil {
		return m.failed
	}
	return ctx.Err()
}
func (m *Memory) size() int { return len(m.nonces) + len(m.restrictions) + len(m.budgets) }

// Track the earliest possible expiry so sustained traffic at capacity
// does not cause a full scan on every rejected admission.
func (m *Memory) trackExpiry(exp time.Time) {
	if m.nextSweep.IsZero() || exp.Before(m.nextSweep) {
		m.nextSweep = exp
	}
}
func (m *Memory) prune(now time.Time) {
	m.nextSweep = time.Time{}
	expired := func(t time.Time) bool {
		if !t.After(now) {
			return true
		}
		m.trackExpiry(t)
		return false
	}
	maps.DeleteFunc(m.nonces, func(_ string, t time.Time) bool { return expired(t) })
	for k, b := range m.budgets {
		if expired(b.deadline()) {
			delete(m.budgets, k)
		} else if b.Previous != nil && expired(b.Previous.deadline()) {
			b.Previous = nil
			m.budgets[k] = b
		}
	}
	maps.DeleteFunc(m.restrictions, func(_ restrictionKey, r Restriction) bool { return expired(r.ExpiresAt) })
}
func (m *Memory) full(now time.Time) bool {
	if !m.nextSweep.IsZero() && !now.Before(m.nextSweep) {
		m.prune(now)
	}
	return m.size() >= m.limit
}

func (m *Memory) Consume(ctx context.Context, tenant, nonce string, expiresAt time.Time) (bool, error) {
	if m.file != nil {
		var g bool
		err := m.file.commit(ctx, func() error {
			var err error
			g, err = m.consume(tenant, nonce, expiresAt)
			return err
		})
		if err != nil {
			return false, err
		}
		return g, nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.check(ctx); err != nil {
		return false, err
	}
	return m.consume(tenant, nonce, expiresAt)
}

func (m *Memory) consume(tenant, nonce string, expiresAt time.Time) (bool, error) {
	now := time.Now()
	if tenant == "" || nonce == "" || !expiresAt.After(now) {
		return false, ErrInvalid
	}
	k := digest(tenant, nonce)
	if m.nonces[k].After(now) {
		return false, nil
	}
	if m.full(now) {
		return false, ErrCapacity
	}
	m.nonces[k] = expiresAt.UTC()
	m.trackExpiry(expiresAt)
	m.changed()
	return true, nil
}

func (m *Memory) Put(ctx context.Context, r Restriction) error {
	if m.file != nil {
		return m.file.commit(ctx, func() error { return m.put(r) })
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.check(ctx); err != nil {
		return err
	}
	return m.put(r)
}

func (m *Memory) put(r Restriction) error {
	now := time.Now()
	if !r.valid() || !r.ExpiresAt.After(now) {
		return ErrInvalid
	}
	if _, ok := m.restrictions[r.key()]; !ok && m.full(now) {
		return ErrCapacity
	}
	r.ExpiresAt = r.ExpiresAt.UTC()
	m.restrictions[r.key()] = r
	m.trackExpiry(r.ExpiresAt)
	m.changed()
	return nil
}

func (m *Memory) Delete(ctx context.Context, kind string, target enforce.Target) error {
	if m.file != nil {
		return m.file.commit(ctx, func() error { return m.delete(kind, target) })
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.check(ctx); err != nil {
		return err
	}
	return m.delete(kind, target)
}

func (m *Memory) delete(kind string, target enforce.Target) error {
	k := restrictionKey{kind, target}
	if !k.valid() {
		return ErrInvalid
	}
	delete(m.restrictions, k)
	m.changed()
	return nil
}

func (m *Memory) List(ctx context.Context) ([]Restriction, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.check(ctx); err != nil {
		return nil, err
	}
	m.prune(time.Now())
	return slices.Collect(maps.Values(m.restrictions)), nil
}

func (m *Memory) Reserve(ctx context.Context, q BudgetReservation) (BudgetGrant, error) {
	if m.file != nil {
		var g BudgetGrant
		err := m.file.commit(ctx, func() error {
			var err error
			g, err = m.reserve(q)
			return err
		})
		if err != nil {
			return BudgetGrant{Degraded: g.Allowed}, err
		}
		return g, nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.check(ctx); err != nil {
		return BudgetGrant{}, err
	}
	return m.reserve(q)
}

func (m *Memory) reserve(q BudgetReservation) (BudgetGrant, error) {
	if !q.valid() {
		return BudgetGrant{}, ErrInvalid
	}
	return m.reserveAt(q, time.Now(), q.lease())
}

func (m *Memory) reserveAt(q BudgetReservation, now time.Time, lease BudgetLease) (BudgetGrant, error) {
	full := m.full(now)
	b, exists := m.budgets[lease.Key]
	if !now.Before(b.ExpiresAt) {
		next := budget{WindowID: lease.WindowID, Window: q.Window, ExpiresAt: now.Add(q.Window), Pending: make(map[string]int64)}
		if exists {
			// The preceding window has already aged out by this rollover.
			previous := b
			previous.Previous = nil
			next.Previous = &previous
		}
		b = next
	}
	if q.Cost > q.Limit-b.Used || q.MaxInflight > 0 && b.Inflight >= q.MaxInflight {
		return deniedGrant(b.Used, q.Limit-q.Cost, b.Inflight, b.ExpiresAt.Sub(now)), nil
	}
	if q.CheckOnly {
		return BudgetGrant{Used: b.Used, Inflight: b.Inflight}, nil
	}
	if !exists && full || b.Inflight >= defaultLimit {
		return BudgetGrant{}, ErrCapacity
	}
	if b.Pending == nil {
		// Existing version-1 snapshots have aggregate counts only.
		b.Pending = make(map[string]int64)
		b.WindowID, b.Window = lease.WindowID, q.Window
	}
	if _, duplicate := b.Pending[lease.ID]; duplicate {
		return BudgetGrant{}, ErrInvalid
	}
	lease.WindowID = b.WindowID
	b.Pending[lease.ID] = lease.Reserved
	b.Used += q.Cost
	b.Inflight++
	m.trackExpiry(b.ExpiresAt)
	m.budgets[lease.Key] = b
	m.changed()
	return BudgetGrant{Lease: lease, Allowed: true, Used: b.Used, Inflight: b.Inflight}, nil
}

func (m *Memory) Settle(ctx context.Context, key, windowID, id string, window time.Duration, reserved, actual int64) (int64, error) {
	if m.file != nil {
		var g int64
		err := m.file.commit(ctx, func() error {
			var err error
			g, err = m.settle(key, windowID, id, window, reserved, actual)
			return err
		})
		if err != nil {
			return 0, err
		}
		return g, nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.check(ctx); err != nil {
		return 0, err
	}
	return m.settle(key, windowID, id, window, reserved, actual)
}

func (m *Memory) settle(key, windowID, id string, window time.Duration, reserved, actual int64) (int64, error) {
	lease := BudgetLease{ID: id, Key: key, WindowID: windowID, Window: window, Reserved: reserved}
	if !lease.valid() || actual < 0 {
		return 0, ErrInvalid
	}
	return m.settleAt(lease, actual, time.Now())
}

func (m *Memory) settleAt(lease BudgetLease, actual int64, now time.Time) (int64, error) {
	reserved := lease.Reserved
	current := m.budgets[lease.Key]
	b := &current
	if b.WindowID != lease.WindowID {
		b = b.Previous
	}
	if b == nil || b.WindowID != lease.WindowID || !now.Before(b.deadline()) {
		return 0, nil
	}
	// Consume the outstanding token instead of accumulating settled IDs.
	estimate, pending := b.Pending[lease.ID]
	if !pending {
		return b.Settled, nil
	}
	if b.Window != lease.Window || estimate != lease.Reserved || b.Used < reserved || b.Used-reserved > math.MaxInt64-actual {
		return 0, ErrSettlement
	}
	b.Used = b.Used - reserved + actual
	b.Settled += actual
	b.Inflight--
	delete(b.Pending, lease.ID)
	m.trackExpiry(b.deadline())
	m.budgets[lease.Key] = current
	m.changed()
	return b.Settled, nil
}

func (m *Memory) changed() {
	if m.file != nil {
		m.file.dirty = true
	}
}

func (m *Memory) Close() error {
	if m.file != nil {
		m.file.drain()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return m.failed
	}
	m.closed = true
	if m.file != nil {
		m.failed = errors.Join(m.failed, m.file.lock.Close())
	}
	return m.failed
}
