package live

import (
	"crypto/rand"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/event"
)

const allowanceCapacity = 256

var (
	ErrAllowanceConflict = errors.New("rules changed or allowance already active")
	ErrAllowanceMissing  = errors.New("budget row or allowance expired or absent")
	ErrAllowanceInvalid  = errors.New("invalid or ineligible route allowance")
	ErrAllowanceFull     = errors.New("route allowances unavailable or at capacity")
)

// RouteAllowance is the public projection. Only the private map key holds
// the enforcement target, which must never be returned to the operator.
type RouteAllowance struct {
	AllowanceID   string        `json:"allowance_id"`
	Scope         enforce.Scope `json:"scope"`
	ClientRef     string        `json:"client_ref"`
	RouteTemplate string        `json:"route_template"`
	Reason        string        `json:"reason"`
	CreatedAt     time.Time     `json:"created_at"`
	ExpiresAt     time.Time     `json:"expires_at"`
}

type routeAllowances struct {
	mu      sync.RWMutex
	entries map[budgetKey]RouteAllowance
}

// Never compute an anonymous fingerprint for a policy that cannot match it.
func (c *Coordinator) routeAllowanceID(r *RequestFacts) string {
	if c.view.Load() == nil || (r.SessionRef == "" && r.CredentialRef == "") || r.WorkloadClass == "authorized_batch" || r.exempts("D10") {
		return ""
	}
	id := c.allowances.lookup(budgetKey{r.target(), r.RouteTemplate})
	if id == "" || r.pack.DetectorRules().ExfilBudget.BlockScope != "route" || c.exempt(*r) {
		return ""
	}
	return id
}

func (s *routeAllowances) lookup(k budgetKey) string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if a, ok := s.entries[k]; ok && time.Now().Before(a.ExpiresAt) {
		return a.AllowanceID
	}
	return ""
}

func (s *routeAllowances) count() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	now, n := time.Now(), 0
	for _, a := range s.entries {
		if now.Before(a.ExpiresAt) {
			n++
		}
	}
	return n
}

// Caller holds the write lock.
func (s *routeAllowances) sweep(now time.Time) {
	for k, a := range s.entries {
		if !now.Before(a.ExpiresAt) {
			delete(s.entries, k)
		}
	}
}

func (c *Coordinator) RouteAllowances(tenant string) []RouteAllowance {
	s := &c.allowances
	s.mu.RLock()
	now := time.Now()
	out := make([]RouteAllowance, 0, len(s.entries))
	for k, a := range s.entries {
		if (tenant == "" || k.target.Tenant == tenant) && now.Before(a.ExpiresAt) {
			out = append(out, a)
		}
	}
	s.mu.RUnlock()
	slices.SortFunc(out, func(a, b RouteAllowance) int { return a.ExpiresAt.Compare(b.ExpiresAt) })
	return out
}

type allowanceRequest struct {
	tenant, hash, client, route, reason string
	ttl                                 time.Duration
	reply                               chan allowanceResult
}

type allowanceResult struct {
	allowance RouteAllowance
	err       error
}

// CreateRouteAllowance serializes resolution with observations and eviction.
// Reject a saturated FIFO without queuing a change that could take effect later.
func (c *Coordinator) CreateRouteAllowance(tenant, hash, client, route, reason string, ttl time.Duration) (RouteAllowance, error) {
	if ttl < time.Minute || ttl > 24*time.Hour || !event.ValidRef(reason) || strings.HasPrefix(reason, "tg_hk_") ||
		!event.ValidRef(tenant) || !event.ValidRef(client) || hash == "" || !budgetTemplate(route) || strings.Contains(route, "*") {
		return RouteAllowance{}, ErrAllowanceInvalid
	}
	v := c.view.Load()
	if v == nil {
		return RouteAllowance{}, ErrAllowanceMissing
	}
	q := &allowanceRequest{tenant: tenant, hash: hash, client: client, route: route, reason: reason, ttl: ttl, reply: make(chan allowanceResult, 1)}
	select {
	case v.updates <- budgetUpdate{create: q}:
		select {
		case result := <-q.reply:
			return result.allowance, result.err
		case <-c.stop:
		}
	default:
	}
	return RouteAllowance{}, ErrAllowanceFull
}

func (v *budgetView) createAllowance(c *Coordinator, q *allowanceRequest, revision uint64) (RouteAllowance, error) {
	s := &c.allowances
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	s.sweep(now)
	if q.hash != v.hash || q.hash != c.Rules().Hash() || revision != v.revision.Load() {
		return RouteAllowance{}, ErrAllowanceConflict
	}
	for k, a := range s.entries {
		if k.target.Tenant == q.tenant && k.route == q.route && a.ClientRef == q.client {
			return RouteAllowance{}, ErrAllowanceConflict
		}
	}
	cut := now.Add(-time.Duration(v.policy.Window))
	for k, w := range v.rows {
		if k.target.Tenant != q.tenant || k.route != q.route || w.row.ClientRef != q.client || !w.row.LastSeen.After(cut) {
			continue
		}
		r := w.read(cut)
		r.derive(now, v.policy.BlockScope, RouteAllowance{})
		if !r.CanAllow {
			return RouteAllowance{}, ErrAllowanceInvalid
		}
		if len(s.entries) >= allowanceCapacity {
			return RouteAllowance{}, ErrAllowanceFull
		}
		if s.entries == nil {
			s.entries = make(map[budgetKey]RouteAllowance)
		}
		a := RouteAllowance{AllowanceID: "ra_" + rand.Text(), Scope: k.target.Scope, ClientRef: r.ClientRef, RouteTemplate: k.route, Reason: q.reason, CreatedAt: now, ExpiresAt: now.Add(q.ttl)}
		s.entries[k] = a
		return a, nil
	}
	return RouteAllowance{}, ErrAllowanceMissing
}

func (c *Coordinator) RevokeRouteAllowance(tenant, id string) (RouteAllowance, error) {
	s := &c.allowances
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweep(time.Now())
	for k, a := range s.entries {
		if k.target.Tenant == tenant && a.AllowanceID == id {
			delete(s.entries, k)
			return a, nil
		}
	}
	return RouteAllowance{}, ErrAllowanceMissing
}
