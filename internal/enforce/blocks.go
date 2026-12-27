package enforce

import (
	"container/heap"
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/0xauditx/trailglass/internal/event"
)

type Scope string

const (
	Session         Scope = "session"
	ScopeSession          = Session
	ScopeCredential Scope = "credential"
	FingerprintNet  Scope = "fingerprint_net"
	HoneyKey        Scope = "honey_key"
	Network         Scope = "network"
)

func (s Scope) Valid() bool {
	switch s {
	case Session, ScopeCredential, FingerprintNet, HoneyKey, Network:
		return true
	}
	return false
}

// ValidCredentialRef checks the digest format at external input boundaries.
// A well-formed digest is still not proof of a session.
func ValidCredentialRef(ref string) bool {
	digest, ok := strings.CutPrefix(ref, "cred_")
	if !ok || len(digest) != base64.RawURLEncoding.EncodedLen(sha256.Size) {
		return false
	}
	var decoded [sha256.Size]byte
	n, err := base64.RawURLEncoding.Strict().Decode(decoded[:], []byte(digest))
	return err == nil && n == sha256.Size
}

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

// RestrictionBackend performs local lookups and queues persistence off-path.
type RestrictionBackend interface {
	Lookup(Target) (Block, bool)
	IsAllowlisted(Target) bool
	Put(kind string, b Block) error
	Delete(kind string, k Target) error
	List() []Block
	ActiveBlocks() int
}

// Blocks never evicts a live block to admit a new one.
type Blocks struct {
	active         BlockCounter
	backend        RestrictionBackend
	mu             sync.RWMutex
	limit          int
	blocks, allows map[Target]Block
	nextSweep      time.Time
}

func NewBlocks(limit int) *Blocks {
	return NewBlocksWithBackend(limit, nil)
}

func NewBlocksWithBackend(limit int, backend RestrictionBackend) *Blocks {
	if limit <= 0 || limit > 65536 {
		limit = 65536
	}
	return &Blocks{backend: backend, limit: limit, blocks: make(map[Target]Block), allows: make(map[Target]Block)}
}

func (b *Blocks) put(kind string, k Target, ttl time.Duration, reason string) (bool, bool) {
	if !event.ValidRef(k.Tenant) || !event.ValidRef(k.Ref) || ttl <= 0 {
		return false, false
	}
	if !k.Scope.Valid() {
		return false, false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	now := time.Now()
	entry := Block{k, now.Add(ttl).UTC(), reason}
	table := b.blocks
	if kind == "allowlist" {
		table = b.allows
	}
	var old Block
	var active bool
	if b.backend != nil {
		if kind == "block" {
			old, active = b.backend.Lookup(k)
		} else {
			active = b.backend.IsAllowlisted(k)
		}
	} else {
		if !now.Before(b.nextSweep) {
			b.sweep(now)
		}
		v, exists := table[k]
		if !exists && len(table) >= b.limit {
			return false, false
		}
		old, active = v, exists && v.ExpiresAt.After(now)
	}
	if active && reason != Explicit && (old.Reason == Explicit || old.ExpiresAt.After(entry.ExpiresAt)) {
		return true, false
	}
	if b.backend != nil {
		if b.backend.Put(kind, entry) != nil {
			return false, false
		}
	} else {
		table[k] = entry
		if kind == "block" {
			b.active.Set(k, entry.ExpiresAt)
		}
	}
	return true, !active
}

func (b *Blocks) Add(k Target, ttl time.Duration) bool {
	ok, _ := b.put("block", k, ttl, Explicit)
	return ok
}
func (b *Blocks) AddDetected(k Target, ttl time.Duration, reason string) bool {
	ok, _ := b.AddDetectedWithState(k, ttl, reason)
	return ok
}
func (b *Blocks) AddDetectedWithState(k Target, ttl time.Duration, reason string) (ok, addedNew bool) {
	if k.Scope != Session && k.Scope != ScopeCredential && k.Scope != FingerprintNet {
		return false, false
	}
	switch reason {
	case DeniedSweep, Violation, HoneySubmit, PathSweepBlock, ExfilBlock, GraphQLBlock:
		return b.put("block", k, ttl, reason)
	}
	return false, false
}
func (b *Blocks) AddAllowlist(k Target, ttl time.Duration) bool {
	ok, _ := b.put("allowlist", k, ttl, Explicit)
	return ok
}

func (b *Blocks) Remove(k Target)          { b.TryRemove(k) }
func (b *Blocks) TryRemove(k Target) bool  { return b.remove("block", k) }
func (b *Blocks) RemoveAllowlist(k Target) { b.remove("allowlist", k) }
func (b *Blocks) remove(kind string, k Target) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.backend != nil {
		return b.backend.Delete(kind, k) == nil
	}
	if kind == "block" {
		delete(b.blocks, k)
		b.active.Set(k, time.Time{})
	} else {
		delete(b.allows, k)
	}
	return true
}

func (b *Blocks) Lookup(k Target) (Block, bool) {
	if b.backend != nil {
		return b.backend.Lookup(k)
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	v, ok := b.blocks[k]
	return v, ok && time.Now().Before(v.ExpiresAt)
}

func (b *Blocks) IsBlocked(k Target) bool { _, ok := b.Lookup(k); return ok }
func (b *Blocks) IsAllowlisted(k Target) bool {
	if b.backend != nil {
		return b.backend.IsAllowlisted(k)
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	v, ok := b.allows[k]
	return ok && time.Now().Before(v.ExpiresAt)
}

func (b *Blocks) List() []Block {
	if b.backend != nil {
		return b.backend.List()
	}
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
	for i, table := range []map[Target]Block{b.blocks, b.allows} {
		for k, v := range table {
			if !v.ExpiresAt.After(now) {
				delete(table, k)
				if i == 0 {
					b.active.Set(k, time.Time{})
				}
			}
		}
	}
	b.nextSweep = now.Add(time.Second)
}

// BlockCounter tracks effective restrictions with a single timer, even
// when there are no requests or sync polls between metrics scrapes.
type BlockCounter struct {
	count    atomic.Int64
	mu       sync.Mutex
	byTarget map[Target]*blockDeadline
	due      blockDeadlines
	timer    *time.Timer
	stopped  bool
}

type blockDeadline struct {
	target Target
	until  time.Time
	index  int
}
type blockDeadlines []*blockDeadline

func (h blockDeadlines) Len() int           { return len(h) }
func (h blockDeadlines) Less(i, j int) bool { return h[i].until.Before(h[j].until) }
func (h blockDeadlines) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].index, h[j].index = i, j
}
func (h *blockDeadlines) Push(x any) {
	d := x.(*blockDeadline)
	d.index = len(*h)
	*h = append(*h, d)
}
func (h *blockDeadlines) Pop() any {
	i := len(*h) - 1
	d := (*h)[i]
	(*h)[i] = nil
	*h = (*h)[:i]
	return d
}

func (c *BlockCounter) ActiveBlocks() int { return int(c.count.Load()) }

// Set replaces the deadline for one effective block. A zero deadline
// removes it, including when a pending delete masks a remote restriction.
func (c *BlockCounter) Set(k Target, until time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	d := c.byTarget[k]
	if d != nil && d.until.Equal(until) {
		return
	}
	if until.IsZero() {
		if d == nil {
			return
		}
		heap.Remove(&c.due, d.index)
		delete(c.byTarget, k)
	} else if d != nil {
		d.until = until
		heap.Fix(&c.due, d.index)
	} else {
		if c.byTarget == nil {
			c.byTarget = make(map[Target]*blockDeadline)
		}
		d = &blockDeadline{target: k, until: until}
		c.byTarget[k] = d
		heap.Push(&c.due, d)
	}
	c.schedule()
}

// Replace publishes a full refresh in one step, without transiently
// reporting zero or exposing both the base and pending value of a key.
func (c *BlockCounter) Replace(deadlines map[Target]time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	// Most entries survive successive refreshes. Reuse their nodes.
	if c.byTarget == nil && len(deadlines) > 0 {
		c.byTarget = make(map[Target]*blockDeadline, len(deadlines))
	}
	clear(c.due)
	c.due = c.due[:0]
	for k, d := range c.byTarget {
		until, ok := deadlines[k]
		if !ok {
			delete(c.byTarget, k)
			continue
		}
		d.until, d.index = until, len(c.due)
		c.due = append(c.due, d)
	}
	for k, until := range deadlines {
		if c.byTarget[k] != nil {
			continue
		}
		d := &blockDeadline{target: k, until: until, index: len(c.due)}
		c.byTarget[k] = d
		c.due = append(c.due, d)
	}
	heap.Init(&c.due)
	c.schedule()
}

// Stop releases the expiry timer when its owning table shuts down.
func (c *BlockCounter) Stop() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.stopped = true
	if c.timer != nil {
		c.timer.Stop()
	}
}

func (b *Blocks) Stop() { b.active.Stop() }

func (c *BlockCounter) schedule() {
	if c.stopped {
		return
	}
	now := time.Now()
	for len(c.due) > 0 && !c.due[0].until.After(now) {
		delete(c.byTarget, heap.Pop(&c.due).(*blockDeadline).target)
	}
	c.count.Store(int64(len(c.due)))
	if len(c.due) == 0 {
		if c.timer != nil {
			c.timer.Stop()
		}
		return
	}
	wait := time.Until(c.due[0].until)
	if c.timer == nil {
		c.timer = time.AfterFunc(wait, func() {
			c.mu.Lock()
			defer c.mu.Unlock()
			c.schedule()
		})
	} else {
		c.timer.Reset(wait)
	}
}

func (b *Blocks) ActiveBlocks() int {
	if b.backend != nil {
		return b.backend.ActiveBlocks()
	}
	return b.active.ActiveBlocks()
}
