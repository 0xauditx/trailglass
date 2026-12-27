// Package store provides local and shared enforcement state. Remote operations
// belong on bounded workers. SyncedBlocks serves restriction decisions locally.
package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"strconv"
	"time"

	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/event"
)

type NonceStore interface {
	Consume(ctx context.Context, tenant, nonce string, expiresAt time.Time) (bool, error)
	Close() error
}
type Restriction struct {
	Target    enforce.Target `json:"target"`
	ExpiresAt time.Time      `json:"expires_at"`
	Reason    string         `json:"reason"`
	Kind      string         `json:"kind"`
}
type RestrictionStore interface {
	Put(ctx context.Context, r Restriction) error
	Delete(ctx context.Context, kind string, target enforce.Target) error
	List(ctx context.Context) ([]Restriction, error)
	Close() error
}
type BudgetReservation struct {
	Tenant, ScopeKey, RouteKey string
	Window                     time.Duration
	Limit                      int64
	Cost                       int64
	MaxInflight                int
	// CheckOnly reports a concurrent shared denial when local limits
	// already reject the request. It never allocates a lease or a window.
	CheckOnly bool
}

// BudgetLease identifies one admission. Key is a digest, never a raw identity.
// A window accepts new work for Window, then only settlements for one more
// Window. Neither a new reservation nor a settlement refreshes the deadline.
type BudgetLease struct {
	ID, Key, WindowID string
	Window            time.Duration
	Reserved          int64
}

func (q BudgetReservation) lease() BudgetLease {
	return BudgetLease{ID: rand.Text(), WindowID: rand.Text(), Key: q.key(), Window: q.Window, Reserved: q.Cost}
}

func (l BudgetLease) valid() bool {
	return len(l.Key) == 64 && l.ID != "" && l.WindowID != "" && l.Window > 0 && l.Reserved >= 0
}

type BudgetDenialReason string

const (
	DeniedBudget          BudgetDenialReason = "budget"
	DeniedInflight        BudgetDenialReason = "inflight"
	DeniedRequestTooLarge BudgetDenialReason = "request_too_large"
)

type BudgetGrant struct {
	Reason     BudgetDenialReason
	RetryAfter time.Duration
	Lease      BudgetLease
	Allowed    bool
	Used       int64
	Inflight   int
	Degraded   bool
}

// Both backends compare used with limit - cost. A negative threshold
// cannot fit even in an empty window.
func deniedGrant(used, threshold int64, inflight int, remaining time.Duration) BudgetGrant {
	g := BudgetGrant{Used: used, Inflight: inflight, RetryAfter: remaining}
	switch {
	case threshold < 0:
		g.Reason = DeniedRequestTooLarge
		g.RetryAfter = 0
	case used > threshold:
		g.Reason = DeniedBudget
	default:
		g.Reason = DeniedInflight
		g.RetryAfter = time.Second
	}
	return g
}

type SettlementOutcome string

const (
	SettlementApplied         SettlementOutcome = "applied"
	SettlementAlreadyConsumed SettlementOutcome = "already_consumed"
	SettlementExpired         SettlementOutcome = "expired"
	SettlementError           SettlementOutcome = "error"
)

type Settlement struct {
	Used    int64 // delivered usage only, excluding pending leases
	Outcome SettlementOutcome
}

// BudgetStore issues a lease only on admission. Replaying a consumed or
// expired lease never decrements another reservation's in-flight count.
type BudgetStore interface {
	Reserve(ctx context.Context, req BudgetReservation) (BudgetGrant, error)
	SettleBudget(ctx context.Context, lease BudgetLease, actual int64) (Settlement, error)
	Close() error
}

// BudgetLedger keeps the lease intact at call sites, including when a
// BudgetStore is wrapped by the evaluation harness.
type BudgetLedger struct{ BudgetStore }

func (b BudgetLedger) Settle(ctx context.Context, lease BudgetLease, actual int64) (int64, error) {
	if !lease.valid() || actual < 0 {
		return 0, ErrInvalid
	}
	result, err := b.SettleBudget(ctx, lease, actual)
	return result.Used, err
}

var (
	ErrCapacity   = errors.New("store capacity exceeded")
	ErrInvalid    = errors.New("invalid store input")
	ErrClosed     = errors.New("store closed")
	ErrSettlement = errors.New("no matching budget reservation")
)

const defaultLimit = 65536

type restrictionKey struct {
	Kind   string
	Target enforce.Target
}

func (r Restriction) key() restrictionKey { return restrictionKey{r.Kind, r.Target} }
func (k restrictionKey) valid() bool {
	switch k.Target.Scope {
	case enforce.Session, enforce.ScopeCredential, enforce.Network, enforce.HoneyKey, enforce.FingerprintNet:
		return (k.Kind == "block" || k.Kind == "allowlist") && event.ValidRef(k.Target.Tenant) && event.ValidRef(k.Target.Ref)
	}
	return false
}
func (r Restriction) valid() bool {
	return r.key().valid() && !r.ExpiresAt.IsZero() && len(r.Reason) <= 1024
}

// Length-prefix the components to keep tenant and route namespaces disjoint.
// Neither raw nonces nor budget identifiers enter persisted keys.
func digest(parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(p)))
		h.Write(n[:])
		h.Write([]byte(p))
	}
	return hex.EncodeToString(h.Sum(nil))
}
func (q BudgetReservation) key() string {
	return digest(q.Tenant, q.ScopeKey, q.RouteKey, strconv.FormatInt(int64(q.Window), 10))
}
func (q BudgetReservation) valid() bool {
	return q.Tenant != "" && q.ScopeKey != "" && q.RouteKey != "" && q.Window > 0 && q.Limit >= 0 && q.Cost >= 0 && q.MaxInflight >= 0
}
