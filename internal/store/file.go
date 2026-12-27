package store

import (
	"context"
	"errors"
	"maps"
	"math"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

type snapshotFile struct {
	path    string
	lock    *os.File
	publish func(string, any) error
	dirty   bool // protected by Memory.mu
	gate    sync.RWMutex
	closing bool
	queue   chan *mutation
	done    chan struct{}
}
type snapshot struct {
	Version      int
	Nonces       map[string]time.Time
	Restrictions []Restriction
	Budgets      map[string]budget
}

// Version 1 snapshots may predate Settled, including the grace window.
func (b *budget) restore() bool {
	if b.Used < 0 || b.Inflight < len(b.Pending) || b.ExpiresAt.IsZero() {
		return false
	}
	if b.WindowID == "" {
		if b.Window != 0 || len(b.Pending) != 0 || b.Previous != nil {
			return false
		}
	} else if b.Window <= 0 || len(b.Pending) > defaultLimit {
		return false
	}
	var reserved int64
	for id, cost := range b.Pending {
		if id == "" || cost < 0 || cost > math.MaxInt64-reserved {
			return false
		}
		reserved += cost
	}
	if b.Settled == 0 {
		// Legacy windows have no settled field. Keep every pending lease
		// charged even if the old aggregate was smaller than their sum.
		b.Settled = max(0, b.Used-reserved)
		b.Used = b.Settled + reserved
	} else if b.Settled < 0 || b.Settled != b.Used-reserved {
		return false
	}
	p := b.Previous
	return p == nil || p.Previous == nil && p.Window == b.Window && p.WindowID != b.WindowID &&
		!p.deadline().After(b.ExpiresAt) && p.restore()
}

// OpenFile returns a single-writer store. Lock a stable inode, since every
// successful commit replaces state.json. Use Redis for concurrent replicas.
func OpenFile(stateDir string, maxEntries int) (store *Memory, err error) {
	if stateDir == "" {
		return nil, ErrInvalid
	}
	if err = os.MkdirAll(stateDir, 0700); err != nil {
		return nil, err
	}
	lock, err := os.OpenFile(filepath.Join(stateDir, ".state.lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, lock.Close())
		}
	}()
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return nil, err
	}
	m := NewMemory(maxEntries)
	m.file = &snapshotFile{path: filepath.Join(stateDir, "state.json"), lock: lock, publish: publish,
		queue: make(chan *mutation, 256), done: make(chan struct{})}
	defer func() {
		if err == nil {
			go m.writeBatches()
		}
	}()
	var s snapshot
	if err = readPrivate(m.file.path, &s); errors.Is(err, os.ErrNotExist) {
		if err = m.flush(); err != nil {
			return nil, err
		}
		return m, nil
	} else if err != nil {
		return nil, err
	}
	if s.Version != 1 || s.Nonces == nil || s.Budgets == nil || s.Restrictions == nil {
		return nil, ErrInvalid
	}
	for key, exp := range s.Nonces {
		if len(key) != 64 || exp.IsZero() {
			return nil, ErrInvalid
		}
	}
	for key, b := range s.Budgets {
		if len(key) != 64 || !b.restore() {
			return nil, ErrInvalid
		}
		s.Budgets[key] = b
	}
	m.nonces, m.budgets = s.Nonces, s.Budgets
	for _, r := range s.Restrictions {
		if !r.valid() {
			return nil, ErrInvalid
		}
		if _, ok := m.restrictions[r.key()]; ok {
			return nil, ErrInvalid
		}
		m.restrictions[r.key()] = r
	}
	m.prune(time.Now())
	if m.size() > m.limit {
		return nil, ErrCapacity
	}
	return m, nil
}

// A queued caller can withdraw until the writer claims it. After that
// point only the durable commit result can resolve the operation.
type mutation struct {
	ctx     context.Context
	apply   func() error
	claimed atomic.Bool
	done    chan error
	err     error
}

func (f *snapshotFile) commit(ctx context.Context, apply func() error) error {
	op := &mutation{ctx: ctx, apply: apply, done: make(chan error, 1)}
	f.gate.RLock()
	if f.closing {
		f.gate.RUnlock()
		return ErrClosed
	}
	select {
	case f.queue <- op:
		f.gate.RUnlock()
	case <-ctx.Done():
		f.gate.RUnlock()
		return ctx.Err()
	}
	select {
	case err := <-op.done:
		return err
	case <-ctx.Done():
		if op.claimed.CompareAndSwap(false, true) {
			return ctx.Err()
		}
		return <-op.done
	}
}

func (f *snapshotFile) drain() {
	f.gate.Lock()
	if !f.closing {
		f.closing = true
		close(f.queue)
	}
	f.gate.Unlock()
	<-f.done
}

func (m *Memory) writeBatches() {
	f := m.file
	defer close(f.done)
	const batchLimit = 64
	batch := make([]*mutation, 0, batchLimit)
	for first := range f.queue {
		batch = append(batch[:0], first)
		// Only this goroutine receives. Never delay a lone mutation.
		for range min(len(f.queue), batchLimit-1) {
			batch = append(batch, <-f.queue)
		}
		m.mu.Lock()
		for _, op := range batch {
			if !op.claimed.CompareAndSwap(false, true) {
				continue
			}
			if op.err = m.check(op.ctx); op.err == nil {
				op.err = op.apply()
			}
		}
		if f.dirty {
			m.flush()
			f.dirty = false
		}
		err := m.failed
		m.mu.Unlock()
		for _, op := range batch {
			if op.err == nil {
				op.err = err
			}
			op.done <- op.err
		}
		clear(batch)
	}
}

// Publication includes file sync, atomic rename and directory sync. A
// failed sync has an ambiguous commit point, so reject use until reopened.
func (m *Memory) flush() error {
	m.failed = m.file.publish(m.file.path, snapshot{1, m.nonces, slices.AppendSeq([]Restriction{}, maps.Values(m.restrictions)), m.budgets})
	return m.failed
}
