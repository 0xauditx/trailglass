package store

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/0xauditx/trailglass/internal/enforce"
)

// DeltaRestrictionStore optionally supports ordered replay after a snapshot.
type DeltaRestrictionStore interface {
	RestrictionStore
	Snapshot(ctx context.Context) (rows []Restriction, seq uint64, err error)
	ChangesSince(ctx context.Context, after uint64) (changes []RestrictionDelta, next uint64, fullResync bool, err error)
}

type RestrictionDelta struct {
	Seq         uint64      `json:"seq"`
	Delete      bool        `json:"delete"`
	Restriction Restriction `json:"restriction"`
}

// SyncStats counts successful refreshes. Idle polls exclude delta batches.
type SyncStats struct {
	FullSyncs, DeltaSyncs, IdlePolls, DeltaEvents uint64
	LastSyncUnixNano                              int64
}

// SyncedBlocks owns its worker, not the underlying store. Put/Delete acknowledge
// local admission. Err exposes background failures. Close drains pending writes
// before the caller closes the store.
type SyncedBlocks struct {
	active           enforce.BlockCounter
	syncError        atomic.Bool
	source           RestrictionStore
	interval         time.Duration
	mu               sync.RWMutex
	base             map[restrictionKey]Restriction
	pending          map[restrictionKey]*Restriction
	wake, stop, done chan struct{}
	closed           bool
	err              error
	// Only the refresh worker advances the cursor and publishes stats.
	cursor   uint64
	lastFull time.Time
	stats    atomic.Pointer[SyncStats]
}

func NewSyncedBlocks(ctx context.Context, source RestrictionStore, interval time.Duration) (*SyncedBlocks, error) {
	if source == nil || interval < 0 {
		return nil, ErrInvalid
	}
	if interval == 0 {
		interval = 500 * time.Millisecond
	}
	s := &SyncedBlocks{
		source: source, interval: interval, pending: make(map[restrictionKey]*Restriction),
		wake: make(chan struct{}, 1), stop: make(chan struct{}), done: make(chan struct{}),
	}
	if err := s.refresh(ctx); err != nil {
		return nil, err
	}
	go s.run()
	return s, nil
}

func (s *SyncedBlocks) SyncStats() SyncStats {
	if stats := s.stats.Load(); stats != nil {
		return *stats
	}
	return SyncStats{}
}

func (s *SyncedBlocks) refresh(ctx context.Context) error {
	stats := s.SyncStats()
	source, incremental := s.source.(DeltaRestrictionStore)
	if incremental && !s.lastFull.IsZero() && time.Since(s.lastFull)/s.interval < 60 {
		changes, next, full, err := source.ChangesSince(ctx, s.cursor)
		if err != nil {
			return err
		}
		if !full {
			if len(changes) == 0 {
				stats.IdlePolls++
			} else {
				s.apply(changes)
				stats.DeltaSyncs++
				stats.DeltaEvents += uint64(len(changes))
			}
			s.cursor = next
			stats.LastSyncUnixNano = time.Now().UnixNano()
			s.stats.Store(&stats)
			return nil
		}
	}

	var rows []Restriction
	var seq uint64
	var err error
	if incremental {
		rows, seq, err = source.Snapshot(ctx)
	} else {
		rows, err = s.source.List(ctx)
	}
	if err != nil {
		return err
	}
	next := make(map[restrictionKey]Restriction, len(rows))
	for _, r := range rows {
		next[r.key()] = r
	}
	deadlines := make(map[enforce.Target]time.Time)
	for k, r := range next {
		if k.Kind == "block" {
			deadlines[k.Target] = r.ExpiresAt
		}
	}
	s.mu.Lock()
	s.base = next
	for k, r := range s.pending {
		if k.Kind == "block" {
			if r.ExpiresAt.IsZero() {
				delete(deadlines, k.Target)
			} else {
				deadlines[k.Target] = r.ExpiresAt
			}
		}
	}
	s.active.Replace(deadlines)
	s.mu.Unlock()
	s.cursor, s.lastFull = seq, time.Now()
	stats.FullSyncs++
	stats.LastSyncUnixNano = s.lastFull.UnixNano()
	s.stats.Store(&stats)
	return nil
}

// Untouched expirations are filtered by lookup/List and reclaimed at the
// next full refresh. Walking the whole map here would defeat incremental sync.
func (s *SyncedBlocks) apply(changes []RestrictionDelta) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for _, d := range changes {
		r := d.Restriction
		if d.Delete || !r.ExpiresAt.After(now) {
			delete(s.base, r.key())
		} else {
			s.base[r.key()] = r
		}
		if k := r.key(); k.Kind == "block" && s.pending[k] == nil {
			s.active.Set(k.Target, s.base[k].ExpiresAt)
		}
	}
}

func (s *SyncedBlocks) lookup(k restrictionKey) (Restriction, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	r, ok := s.base[k]
	if local, pending := s.pending[k]; pending {
		r, ok = *local, true
	}
	return r, ok && time.Now().Before(r.ExpiresAt)
}
func (s *SyncedBlocks) Lookup(t enforce.Target) (enforce.Block, bool) {
	r, ok := s.lookup(restrictionKey{"block", t})
	return enforce.Block{Target: r.Target, ExpiresAt: r.ExpiresAt, Reason: r.Reason}, ok
}
func (s *SyncedBlocks) IsBlocked(t enforce.Target) bool { _, ok := s.Lookup(t); return ok }
func (s *SyncedBlocks) IsAllowlisted(t enforce.Target) bool {
	_, ok := s.lookup(restrictionKey{"allowlist", t})
	return ok
}

// List includes local changes even while a remote snapshot is in flight.
func (s *SyncedBlocks) List(ctx context.Context) ([]Restriction, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return nil, ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	now := time.Now()
	rows := make([]Restriction, 0, len(s.base))
	for k, r := range s.base {
		if s.pending[k] == nil && r.ExpiresAt.After(now) {
			rows = append(rows, r)
		}
	}
	for _, r := range s.pending {
		if r.ExpiresAt.After(now) {
			rows = append(rows, *r)
		}
	}
	return rows, nil
}

func (s *SyncedBlocks) Put(ctx context.Context, r Restriction) error {
	if !r.valid() || !r.ExpiresAt.After(time.Now()) {
		return ErrInvalid
	}
	return s.enqueue(ctx, r)
}
func (s *SyncedBlocks) Delete(ctx context.Context, kind string, target enforce.Target) error {
	k := restrictionKey{kind, target}
	if !k.valid() {
		return ErrInvalid
	}
	return s.enqueue(ctx, Restriction{Kind: kind, Target: target})
}
func (s *SyncedBlocks) enqueue(ctx context.Context, r Restriction) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(s.pending) >= 4096 && s.pending[r.key()] == nil {
		return ErrCapacity
	}
	s.pending[r.key()] = &r
	if r.Kind == "block" {
		s.active.Set(r.Target, r.ExpiresAt)
	}
	select {
	case s.wake <- struct{}{}:
	default:
	}
	return nil
}

func (s *SyncedBlocks) flush(ctx context.Context) error {
	for {
		s.mu.RLock()
		var r *Restriction
		for _, r = range s.pending {
			break
		}
		s.mu.RUnlock()
		if r == nil {
			return nil
		}
		var err error
		if !r.ExpiresAt.After(time.Now()) {
			err = s.source.Delete(ctx, r.Kind, r.Target)
		} else {
			err = s.source.Put(ctx, *r)
		}
		if err != nil {
			return err
		}
		s.mu.Lock()
		if r.ExpiresAt.After(time.Now()) {
			s.base[r.key()] = *r
		} else {
			delete(s.base, r.key())
		}
		if s.pending[r.key()] == r {
			delete(s.pending, r.key())
		}
		s.mu.Unlock()
		if err = ctx.Err(); err != nil {
			return err
		}
	}
}

func (s *SyncedBlocks) run() {
	defer close(s.done)
	defer s.active.Stop()
	ticker := time.NewTicker(s.interval)
	defer ticker.Stop()
	var readErr error
	for {
		poll, closing := false, false
		select {
		case <-s.stop:
			closing = true
		case <-ticker.C:
			poll = true
		case <-s.wake:
		}
		// Bound a burst of writes so a continuously busy queue cannot starve polls.
		budget := 100 * time.Millisecond
		if closing {
			budget = time.Second
		}
		ctx, cancel := context.WithTimeout(context.Background(), budget)
		writeErr := s.flush(ctx)
		cancel()
		if poll {
			ctx, cancel = context.WithTimeout(context.Background(), time.Second)
			readErr = s.refresh(ctx)
			cancel()
		}
		s.mu.Lock()
		s.err = errors.Join(readErr, writeErr)
		s.syncError.Store(s.err != nil)
		s.mu.Unlock()
		if closing {
			return
		}
	}
}

func (s *SyncedBlocks) ActiveBlocks() int { return s.active.ActiveBlocks() }
func (s *SyncedBlocks) SyncError() bool   { return s.syncError.Load() }

func (s *SyncedBlocks) Err() error { s.mu.RLock(); defer s.mu.RUnlock(); return s.err }
func (s *SyncedBlocks) Close() error {
	s.mu.Lock()
	if !s.closed {
		s.closed = true
		close(s.stop)
	}
	s.mu.Unlock()
	<-s.done
	return s.Err()
}
