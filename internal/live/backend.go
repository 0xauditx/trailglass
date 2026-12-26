package live

import (
	"context"
	"sync/atomic"

	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/store"
)

// SyncedBlocks only reads local snapshots and enqueues changes. The store
// owns all remote I/O and is closed by the caller after coordinator shutdown.
type restrictionBackend struct {
	*store.SyncedBlocks
	failures *atomic.Uint64
}

func (b restrictionBackend) Put(kind string, v enforce.Block) error {
	return b.SyncedBlocks.Put(context.Background(), store.Restriction{Kind: kind, Target: v.Target, Reason: v.Reason, ExpiresAt: v.ExpiresAt})
}

func (b restrictionBackend) Delete(kind string, k enforce.Target) error {
	err := b.SyncedBlocks.Delete(context.Background(), kind, k)
	if err != nil {
		b.failures.Add(1)
	}
	return err
}

func (b restrictionBackend) List() []enforce.Block {
	rows, err := b.SyncedBlocks.List(context.Background())
	if err != nil {
		b.failures.Add(1)
	}
	out := make([]enforce.Block, 0, len(rows))
	for _, v := range rows {
		if v.Kind == "block" {
			out = append(out, enforce.Block{Target: v.Target, Reason: v.Reason, ExpiresAt: v.ExpiresAt})
		}
	}
	return out
}
