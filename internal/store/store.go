// Package store provides local and shared enforcement state. Remote operations
// belong on bounded workers. SyncedBlocks serves restriction decisions locally.
package store

import (
	"context"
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
}
type BudgetGrant struct {
	Allowed  bool
	Used     int64
	Inflight int
	Degraded bool
}

// Settle once per successful Reserve, within the same fixed window. The
// caller must finish before rollover since settlements carry no window ID.
type BudgetStore interface {
	Reserve(ctx context.Context, req BudgetReservation) (BudgetGrant, error)
	Settle(ctx context.Context, tenant, scopeKey, routeKey string, window time.Duration, reserved, actual int64) (int64, error)
	Close() error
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
