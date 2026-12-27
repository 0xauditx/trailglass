package store

import (
	"testing"
	"time"
)

func syncReplica(t *testing.T, source RestrictionStore, interval time.Duration) *SyncedBlocks {
	t.Helper()
	s, err := NewSyncedBlocks(t.Context(), source, interval)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	})
	return s
}

func (m *mockRedis) scanCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.journal.scans
}

func TestSyncedBlocksIdle(t *testing.T) {
	m := startRedis(t)
	r := m.client(t)
	s := syncReplica(t, r, 0)
	initial := s.SyncStats()
	scans := m.scanCount()
	if scans == 0 || initial.FullSyncs != 1 || initial.LastSyncUnixNano == 0 {
		t.Fatal(scans, initial)
	}
	eventually(t, func() bool { return s.SyncStats().IdlePolls > 0 })
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	stats := s.SyncStats()
	if stats.FullSyncs != 1 || stats.LastSyncUnixNano <= initial.LastSyncUnixNano || stats.DeltaSyncs != 0 ||
		m.scanCount() != scans || m.journal.gets != 1+int(stats.IdlePolls) || m.journal.ranges != 0 {
		t.Fatal("expected only a GET per idle poll", stats)
	}
}

func TestSyncedBlocksReplicaDeltas(t *testing.T) {
	m := startRedis(t)
	a := syncReplica(t, m.client(t), 25*time.Millisecond)
	b := syncReplica(t, m.client(t), 25*time.Millisecond)
	scans := m.scanCount()
	ctx := t.Context()
	item := sample("block")
	if err := a.Put(ctx, item); err != nil {
		t.Fatal(err)
	}
	eventually(t, func() bool { return b.IsBlocked(item.Target) })
	item.Reason = "updated"
	if err := a.Put(ctx, item); err != nil {
		t.Fatal(err)
	}
	eventually(t, func() bool {
		got, ok := b.Lookup(item.Target)
		return ok && got.Reason == item.Reason
	})
	if err := a.Delete(ctx, item.Kind, item.Target); err != nil {
		t.Fatal(err)
	}
	eventually(t, func() bool { return !b.IsBlocked(item.Target) && b.SyncStats().DeltaEvents == 3 })
	if stats := b.SyncStats(); stats.FullSyncs != 1 || stats.DeltaSyncs != 3 || m.scanCount() != scans {
		t.Fatal("expected three delta batches and no additional scans", stats)
	}
}

func TestSyncedBlocksRecovery(t *testing.T) {
	m := startRedis(t)
	r := m.client(t)
	ctx := t.Context()
	block, allow := sample("block"), sample("allowlist")
	if err := r.Put(ctx, block); err != nil {
		t.Fatal(err)
	}
	s := syncReplica(t, m.client(t), 25*time.Millisecond)

	// Lose the deletion and leave only the subsequent write in the log.
	m.mu.Lock()
	delete(m.kv, block.key().redisKey())
	m.journal.seq++
	m.journal.events = nil
	m.mu.Unlock()
	if err := r.Put(ctx, allow); err != nil {
		t.Fatal(err)
	}
	eventually(t, func() bool {
		return !s.IsBlocked(block.Target) && s.IsAllowlisted(allow.Target) && s.SyncStats().FullSyncs >= 2
	})

	m.mu.Lock()
	clear(m.kv)
	clear(m.expires)
	m.journal.seq = 0
	m.journal.events = nil
	m.mu.Unlock()
	eventually(t, func() bool { return !s.IsAllowlisted(allow.Target) && s.SyncStats().FullSyncs >= 3 })
	if err := r.Put(ctx, block); err != nil {
		t.Fatal(err)
	}
	eventually(t, func() bool { return s.IsBlocked(block.Target) && s.SyncStats().DeltaEvents > 0 })
}

func TestSyncedBlocksReconciliation(t *testing.T) {
	m := startRedis(t)
	r := m.client(t)
	item := sample("block")
	if err := r.Put(t.Context(), item); err != nil {
		t.Fatal(err)
	}
	s := syncReplica(t, r, 5*time.Millisecond)
	m.mu.Lock()
	delete(m.kv, item.key().redisKey()) // no journal entry
	m.mu.Unlock()
	eventually(t, func() bool { return s.SyncStats().IdlePolls > 0 })
	if !s.IsBlocked(item.Target) {
		t.Fatal("idle poll discarded the snapshot")
	}
	eventually(t, func() bool { return s.SyncStats().FullSyncs == 2 && !s.IsBlocked(item.Target) })
}

func TestSyncedBlocksListOnly(t *testing.T) {
	for _, name := range []string{"memory", "file"} {
		t.Run(name, func(t *testing.T) {
			var src *Memory
			if name == "file" {
				var err error
				src, err = OpenFile(t.TempDir(), 8)
				if err != nil {
					t.Fatal(err)
				}
			} else {
				src = NewMemory(8)
			}
			t.Cleanup(func() {
				if err := src.Close(); err != nil {
					t.Error(err)
				}
			})
			s := syncReplica(t, src, 10*time.Millisecond)
			item := sample("block")
			if err := src.Put(t.Context(), item); err != nil {
				t.Fatal(err)
			}
			eventually(t, func() bool { return s.IsBlocked(item.Target) && s.SyncStats().FullSyncs >= 2 })
			if stats := s.SyncStats(); stats.DeltaSyncs != 0 || stats.IdlePolls != 0 {
				t.Fatal(stats)
			}
		})
	}
}

func TestSyncedActiveBlocksOverlay(t *testing.T) {
	ctx := t.Context()
	db := NewMemory(16)
	defer db.Close()
	block, allow := sample("block"), sample("allowlist")
	for _, r := range []Restriction{block, allow} {
		if err := db.Put(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	// Drive refresh and flush explicitly so a pending overwrite/delete
	// remains visible across both delta replay and a full replacement.
	s := &SyncedBlocks{source: db, pending: make(map[restrictionKey]*Restriction)}
	check := func(want int) {
		t.Helper()
		rows, err := s.List(ctx)
		blocks := 0
		for _, r := range rows {
			if r.Kind == "block" {
				blocks++
			}
		}
		if err != nil || blocks != want || s.ActiveBlocks() != want {
			t.Fatal(blocks, s.ActiveBlocks(), err)
		}
	}
	if err := s.refresh(ctx); err != nil {
		t.Fatal(err)
	}
	check(1)
	if err := s.Delete(ctx, "block", block.Target); err != nil {
		t.Fatal(err)
	}
	s.apply([]RestrictionDelta{{Restriction: block}})
	check(0)
	if err := s.refresh(ctx); err != nil {
		t.Fatal(err)
	}
	check(0)
	if err := s.Put(ctx, block); err != nil {
		t.Fatal(err)
	}
	s.apply([]RestrictionDelta{{Delete: true, Restriction: block}})
	check(1)
	if err := s.refresh(ctx); err != nil {
		t.Fatal(err)
	}
	check(1)
	if err := s.flush(ctx); err != nil {
		t.Fatal(err)
	}
	check(1)
	s.apply([]RestrictionDelta{{Delete: true, Restriction: block}, {Restriction: allow}})
	check(0)
	block.ExpiresAt = time.Now().Add(30 * time.Millisecond)
	s.apply([]RestrictionDelta{{Restriction: block}})
	check(1)
	eventually(t, func() bool { return s.ActiveBlocks() == 0 })
	check(0)
}
