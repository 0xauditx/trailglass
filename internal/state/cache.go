// Package state contains single-owner, tenant-partitioned replay state.
package state

import (
	"container/heap"
	"container/list"
	"time"
)

type Key struct{ Tenant, ID string }
type Removal uint8

const (
	Expired Removal = iota
	Capacity
	Quota
)

type entry[T any] struct {
	key     Key
	value   T
	expires time.Time
	pos     int
	link    *list.Element
}

type deadlines[T any] []*entry[T]

func (h deadlines[T]) Len() int { return len(h) }
func (h deadlines[T]) Less(i, j int) bool {
	a, b := h[i], h[j]
	if !a.expires.Equal(b.expires) {
		return a.expires.Before(b.expires)
	}
	if a.key.Tenant != b.key.Tenant {
		return a.key.Tenant < b.key.Tenant
	}
	return a.key.ID < b.key.ID
}

func (h deadlines[T]) Swap(i, j int) { h[i], h[j] = h[j], h[i]; h[i].pos = i; h[j].pos = j }
func (h *deadlines[T]) Push(v any)   { e := v.(*entry[T]); e.pos = len(*h); *h = append(*h, e) }
func (h *deadlines[T]) Pop() any {
	a := *h
	n := len(a) - 1
	e := a[n]
	a[n] = nil
	*h = a[:n]
	return e
}

// Cache keeps exactly one deadline and one LRU node per resident key.
// At global saturation only the incoming tenant's own keys can be replaced.
// A new tenant with no victim is refused admission and notified of the loss.
type Cache[T any] struct {
	limit, quota int
	byKey        map[Key]*entry[T]
	tenants      map[string]*list.List
	due          deadlines[T]
	remove       func(Key, T, Removal)
}

func NewCache[T any](limit int, share float64, remove func(Key, T, Removal)) *Cache[T] {
	return &Cache[T]{limit: limit, quota: max(1, int(float64(limit)*share)), byKey: map[Key]*entry[T]{}, tenants: map[string]*list.List{}, remove: remove}
}

func (c *Cache[T]) Len() int { return len(c.byKey) }

// Peek does not disturb replacement order during inspection.
func (c *Cache[T]) Peek(k Key) (T, bool) {
	if e := c.byKey[k]; e != nil {
		return e.value, true
	}
	var zero T
	return zero, false
}

func (c *Cache[T]) Get(k Key) (T, bool) {
	e, ok := c.byKey[k]
	if !ok {
		var zero T
		return zero, false
	}
	c.tenants[k.Tenant].MoveToFront(e.link)
	return e.value, true
}

func (c *Cache[T]) Put(k Key, v T, until time.Time) bool {
	if e := c.byKey[k]; e != nil {
		e.value = v
		e.expires = until
		heap.Fix(&c.due, e.pos)
		c.tenants[k.Tenant].MoveToFront(e.link)
		return true
	}
	l := c.tenants[k.Tenant]
	if l != nil && l.Len() >= c.quota {
		c.drop(l.Back().Value.(*entry[T]), Quota)
	} else if len(c.byKey) >= c.limit {
		if l == nil {
			c.remove(k, v, Capacity)
			return false
		}
		c.drop(l.Back().Value.(*entry[T]), Capacity)
	}
	l = c.tenants[k.Tenant]
	if l == nil {
		l = list.New()
		c.tenants[k.Tenant] = l
	}
	e := &entry[T]{key: k, value: v, expires: until}
	e.link = l.PushFront(e)
	c.byKey[k] = e
	heap.Push(&c.due, e)
	return true
}

func (c *Cache[T]) Delete(k Key) {
	if e := c.byKey[k]; e != nil {
		l := c.tenants[k.Tenant]
		l.Remove(e.link)
		if l.Len() == 0 {
			delete(c.tenants, k.Tenant)
		}
		heap.Remove(&c.due, e.pos)
		delete(c.byKey, k)
	}
}

func (c *Cache[T]) drop(e *entry[T], why Removal) {
	c.Delete(e.key)
	c.remove(e.key, e.value, why)
}

func (c *Cache[T]) Advance(now time.Time) {
	for len(c.due) > 0 && !c.due[0].expires.After(now) {
		c.drop(c.due[0], Expired)
	}
}
