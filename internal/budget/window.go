// Package budget evaluates D10 on supplied facts and time. It owns no clock,
// identities, store connections or enforcement side effects.
package budget

import (
	"container/list"
	"iter"
	"maps"
	"time"
)

// One node per distinct value, ordered by last observation. Expiry and
// capacity enforcement visit only evicted nodes, even on large page limits.
type seen[T comparable] struct {
	id T
	at time.Time
}

type Distinct[T comparable] struct {
	entries map[T]*list.Element
	order   list.List
}

func (m *Distinct[T]) Track(id T, now, cut time.Time, limit int) int {
	var zero T
	if id != zero {
		if m.entries == nil {
			m.entries = make(map[T]*list.Element)
		}
		if node := m.entries[id]; node != nil {
			node.Value = seen[T]{id, now}
			m.order.MoveToBack(node)
		} else {
			m.entries[id] = m.order.PushBack(seen[T]{id, now})
		}
	}
	for head := m.order.Front(); head != nil; head = m.order.Front() {
		first := head.Value.(seen[T])
		if first.at.After(cut) && len(m.entries) <= limit {
			break
		}
		delete(m.entries, first.id)
		m.order.Remove(head)
	}
	return len(m.entries)
}

type increment struct {
	at time.Time
	n  int64
}

type Volume struct {
	samples []increment
	total   int64
}

// Retaining only the newest suffix reaching the block threshold is exact:
// older increments expire first and cannot change either decision.
func (v *Volume) Count(n, limit int, now, cut time.Time) int64 {
	return v.Count64(int64(n), int64(limit), now, cut)
}

func (v *Volume) Count64(n, limit int64, now, cut time.Time) int64 {
	delta := min(max(n, 0), limit)
	// Drop excess from the oldest samples before adding a potentially
	// MaxInt64-sized increment. Only the newest limit units can affect expiry.
	for len(v.samples) > 0 {
		head := v.samples[0]
		if head.at.After(cut) && v.total-head.n < limit-delta {
			if excess := v.total - (limit - delta); excess > 0 {
				v.samples[0].n -= excess
				v.total -= excess
			}
			break
		}
		v.total -= head.n
		v.samples = v.samples[1:]
	}
	if delta > 0 {
		v.samples = append(v.samples, increment{now, delta})
		v.total += delta
	}
	return v.total
}

type RouteWindow struct {
	pages   Distinct[string]
	records Volume
	bytes   Volume
}

func (m *Distinct[T]) Keys() iter.Seq[T] { return maps.Keys(m.entries) }
