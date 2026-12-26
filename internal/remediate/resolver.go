package remediate

import (
	"container/list"
	"net/netip"
	"sync"
	"time"

	"github.com/0xauditx/trailglass/internal/event"
)

type networkKey struct{ tenant, ref string }
type observation struct {
	key     networkKey
	ip      netip.Addr
	expires time.Time
}

// IPResolver holds only live observations. Its zero value is ready for use.
type IPResolver struct {
	mu      sync.Mutex
	limit   int
	order   list.List
	entries map[networkKey]*list.Element
}

func NewIPResolver(maxEntries int) *IPResolver { return &IPResolver{limit: maxEntries} }

func (r *IPResolver) Observe(tenant, networkRef string, ip netip.Addr, ttl time.Duration) {
	if !ip.IsValid() || ip.Zone() != "" || !event.ValidRef(tenant) || !event.ValidRef(networkRef) {
		return
	}
	if ttl <= 0 {
		ttl = 30 * time.Minute
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.entries == nil {
		r.entries = make(map[networkKey]*list.Element)
		if r.limit <= 0 {
			r.limit = 65536
		}
	}
	k := networkKey{tenant, networkRef}
	v := observation{k, ip.Unmap(), time.Now().Add(ttl)}
	if e := r.entries[k]; e != nil {
		e.Value = v
		r.order.MoveToBack(e)
		return
	}
	if r.order.Len() >= r.limit {
		delete(r.entries, r.order.Remove(r.order.Front()).(observation).key)
	}
	r.entries[k] = r.order.PushBack(v)
}

func (r *IPResolver) Resolve(tenant, networkRef string) (netip.Addr, bool) {
	if r == nil {
		return netip.Addr{}, false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	k := networkKey{tenant, networkRef}
	if e := r.entries[k]; e != nil {
		v := e.Value.(observation)
		if time.Now().Before(v.expires) {
			return v.ip, true
		}
		r.order.Remove(e)
		delete(r.entries, k)
	}
	return netip.Addr{}, false
}

func resolveIP(static map[string]string, resolver *IPResolver, tenant, ref string) (netip.Addr, bool) {
	if raw, ok := static[ref]; ok {
		return netip.MustParseAddr(raw).Unmap(), true
	}
	return resolver.Resolve(tenant, ref)
}
