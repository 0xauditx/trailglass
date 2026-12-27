package live

import (
	"testing"
	"time"

	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/store"
)

func TestMetricsDoesNotWaitForShard(t *testing.T) {
	c := create(t, Options{QueueSize: 1})
	hold := make(chan map[string]profileCounts)
	c.shards[0] <- job{profile: hold}
	defer func() { <-hold }()
	c.shards[0] <- job{profile: make(chan map[string]profileCounts, 1)}
	c.RecordUpstreamError("timeout")
	done := make(chan MetricsSnapshot, 1)
	go func() { done <- c.MetricsSnapshot() }()
	select {
	case m := <-done:
		if m.UpstreamErrors[3] != 1 {
			t.Fatal(m)
		}
	case <-time.After(250 * time.Millisecond):
		t.Fatal("metrics waited for shard")
	}
}

func fullAudit(c *Coordinator) {
	d := Decision{DetectorID: "D10", Action: enforce.ActionBlock, ReasonCodes: []string{enforce.ExfilBlock}, EvidenceRefs: []string{"ref"}}
	for range 8192 {
		c.audit.Add(d)
	}
}

func TestMetricsDoesNotReadAudit(t *testing.T) {
	c := create(t, Options{})
	fullAudit(c)
	if len(c.audit.List()) != 8192 {
		t.Fatal("audit not full")
	}
	// List always allocates and clones the ring. A scrape must do neither.
	var m MetricsSnapshot
	if allocs := testing.AllocsPerRun(100, func() { m = c.MetricsSnapshot() }); allocs != 0 || m.D10ExfilBlocks != 8192 {
		t.Fatal("metrics read audit records or missed counters", allocs, m.D10ExfilBlocks)
	}
}

func TestMetricsActiveBlocksExpiryAndSync(t *testing.T) {
	for _, backend := range []string{"local", "synced"} {
		t.Run(backend, func(t *testing.T) {
			var o Options
			if backend == "synced" {
				db := store.NewMemory(16)
				t.Cleanup(func() { db.Close() })
				s, err := store.NewSyncedBlocks(t.Context(), db, time.Hour)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if err := s.Close(); err != nil {
						t.Error(err)
					}
				})
				o.SyncedBlocks = s
			}
			c := create(t, o)
			k := enforce.Target{Tenant: "t", Scope: enforce.Session, Ref: "one"}
			k2 := k
			k2.Ref = "two"
			check := func(want int) {
				t.Helper()
				if n := c.MetricsSnapshot().ActiveBlocks; n != want || len(c.blocks.List()) != want {
					t.Fatalf("count=%d want=%d", n, want)
				}
			}
			if !c.AddAllowlist(k, time.Minute) {
				t.Fatal("allowlist")
			}
			check(0)
			if !c.AddBlock(k, time.Minute) || !c.AddBlock(k, 80*time.Millisecond) || !c.AddBlock(k2, time.Minute) {
				t.Fatal("block")
			}
			check(2)
			c.RemoveBlock(k2)
			check(1)
			if !c.AddBlock(k2, time.Minute) {
				t.Fatal("re-add")
			}
			check(2)
			deadline := time.Now().Add(time.Second)
			for c.MetricsSnapshot().ActiveBlocks != 1 && time.Now().Before(deadline) {
				time.Sleep(time.Millisecond)
			}
			check(1)
			c.RemoveBlock(k2)
			check(0)
		})
	}
}

func BenchmarkMetricsSnapshotEmpty(b *testing.B) {
	c := create(b, Options{})
	b.ReportAllocs()
	for b.Loop() {
		c.MetricsSnapshot()
	}
}

func BenchmarkMetricsSnapshotFullAudit(b *testing.B) {
	c := create(b, Options{})
	fullAudit(c)
	b.ReportAllocs()
	for b.Loop() {
		c.MetricsSnapshot()
	}
}
