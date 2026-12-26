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
	Used      int64
	Inflight  int
	ExpiresAt time.Time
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
	maps.DeleteFunc(m.budgets, func(_ string, b budget) bool { return expired(b.ExpiresAt) })
	maps.DeleteFunc(m.restrictions, func(_ restrictionKey, r Restriction) bool { return expired(r.ExpiresAt) })
}
func (m *Memory) full(now time.Time) bool {
	if !m.nextSweep.IsZero() && !now.Before(m.nextSweep) {
		m.prune(now)
	}
	return m.size() >= m.limit
}

func (m *Memory) Consume(ctx context.Context, tenant, nonce string, expiresAt time.Time) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.check(ctx); err != nil {
		return false, err
	}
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
	err := m.flush()
	return err == nil, err
}

func (m *Memory) Put(ctx context.Context, r Restriction) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.check(ctx); err != nil {
		return err
	}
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
	return m.flush()
}

func (m *Memory) Delete(ctx context.Context, kind string, target enforce.Target) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.check(ctx); err != nil {
		return err
	}
	k := restrictionKey{kind, target}
	if !k.valid() {
		return ErrInvalid
	}
	delete(m.restrictions, k)
	return m.flush()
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
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.check(ctx); err != nil {
		return BudgetGrant{}, err
	}
	if !q.valid() {
		return BudgetGrant{}, ErrInvalid
	}
	now := time.Now()
	k := q.key()
	b := m.budgets[k]
	fresh := !b.ExpiresAt.After(now)
	if fresh {
		b = budget{ExpiresAt: now.Add(q.Window)}
	}
	if q.Cost > q.Limit-b.Used || q.MaxInflight > 0 && b.Inflight >= q.MaxInflight {
		return BudgetGrant{Used: b.Used, Inflight: b.Inflight}, nil
	}
	if fresh && m.full(now) {
		return BudgetGrant{}, ErrCapacity
	}
	b.Used += q.Cost
	b.Inflight++
	m.trackExpiry(b.ExpiresAt)
	m.budgets[k] = b
	return BudgetGrant{Allowed: true, Used: b.Used, Inflight: b.Inflight}, nil
}

func (m *Memory) Settle(ctx context.Context, tenant, scopeKey, routeKey string, window time.Duration, reserved, actual int64) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.check(ctx); err != nil {
		return 0, err
	}
	q := BudgetReservation{Tenant: tenant, ScopeKey: scopeKey, RouteKey: routeKey, Window: window, Cost: reserved}
	if !q.valid() || actual < 0 {
		return 0, ErrInvalid
	}
	k := q.key()
	b := m.budgets[k]
	if !b.ExpiresAt.After(time.Now()) || b.Inflight == 0 || b.Used < reserved || b.Used-reserved > math.MaxInt64-actual {
		return 0, ErrSettlement
	}
	b.Used = b.Used - reserved + actual
	b.Inflight--
	m.budgets[k] = b
	return b.Used, nil
}

func (m *Memory) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return m.failed
	}
	m.closed = true
	if m.file != nil {
		m.prune(time.Now())
		m.failed = errors.Join(m.flush(), m.file.lock.Close())
	}
	return m.failed
}
