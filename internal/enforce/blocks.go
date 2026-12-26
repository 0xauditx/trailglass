package enforce

import (
	"sync"
	"time"

	"github.com/0xauditx/trailglass/internal/event"
)

type Scope string

const (
	Session        Scope = "session"
	FingerprintNet Scope = "fingerprint_net"
	HoneyKey       Scope = "honey_key"
	Network        Scope = "network"
)

type Target struct {
	Tenant string `json:"tenant_ref"`
	Scope  Scope  `json:"scope"`
	Ref    string `json:"target_ref"`
}

type Block struct {
	Target
	ExpiresAt time.Time `json:"expires_at"`
	Reason    string    `json:"reason"`
}

// Blocks never evicts a live block to admit a new one.
type Blocks struct {
	mu             sync.RWMutex
	limit          int
	blocks, allows map[Target]Block
	nextSweep      time.Time
}

func NewBlocks(limit int) *Blocks {
	if limit <= 0 || limit > 65536 {
		limit = 65536
	}
	return &Blocks{limit: limit, blocks: make(map[Target]Block), allows: make(map[Target]Block)}
}

func (b *Blocks) put(table map[Target]Block, k Target, ttl time.Duration, reason string) bool {
	if !event.ValidRef(k.Tenant) || !event.ValidRef(k.Ref) || ttl <= 0 {
		return false
	}
	switch k.Scope {
	case Session, FingerprintNet, HoneyKey, Network:
	default:
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	now := time.Now()
	if !now.Before(b.nextSweep) {
		b.sweep(now)
	}
	old, exists := table[k]
	if !exists && len(table) >= b.limit {
		return false
	}
	if exists && old.ExpiresAt.After(now) && reason != Explicit && (old.Reason == Explicit || old.ExpiresAt.After(now.Add(ttl))) {
		return true
	}
	table[k] = Block{k, now.Add(ttl).UTC(), reason}
	return true
}

func (b *Blocks) Add(k Target, ttl time.Duration) bool { return b.put(b.blocks, k, ttl, Explicit) }
func (b *Blocks) AddDetected(k Target, ttl time.Duration, reason string) bool {
	if k.Scope != Session && k.Scope != FingerprintNet {
		return false
	}
	switch reason {
	case DeniedSweep, Violation, HoneySubmit:
		return b.put(b.blocks, k, ttl, reason)
	}
	return false
}

func (b *Blocks) AddAllowlist(k Target, ttl time.Duration) bool {
	return b.put(b.allows, k, ttl, Explicit)
}

func (b *Blocks) Remove(k Target)          { b.mu.Lock(); defer b.mu.Unlock(); delete(b.blocks, k) }
func (b *Blocks) RemoveAllowlist(k Target) { b.mu.Lock(); defer b.mu.Unlock(); delete(b.allows, k) }
func (b *Blocks) Lookup(k Target) (Block, bool) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	v, ok := b.blocks[k]
	return v, ok && time.Now().Before(v.ExpiresAt)
}

func (b *Blocks) IsBlocked(k Target) bool { _, ok := b.Lookup(k); return ok }
func (b *Blocks) IsAllowlisted(k Target) bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	v, ok := b.allows[k]
	return ok && time.Now().Before(v.ExpiresAt)
}

func (b *Blocks) List() []Block {
	b.mu.RLock()
	defer b.mu.RUnlock()
	now := time.Now()
	out := make([]Block, 0, len(b.blocks))
	for _, v := range b.blocks {
		if now.Before(v.ExpiresAt) {
			out = append(out, v)
		}
	}
	return out
}

func (b *Blocks) Sweep(now time.Time) { b.mu.Lock(); defer b.mu.Unlock(); b.sweep(now) }
func (b *Blocks) sweep(now time.Time) {
	for _, table := range []map[Target]Block{b.blocks, b.allows} {
		for k, v := range table {
			if !v.ExpiresAt.After(now) {
				delete(table, k)
			}
		}
	}
	b.nextSweep = now.Add(time.Second)
}
