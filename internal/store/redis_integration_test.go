package store

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// Use an exclusive, disposable database. Restriction journals are database-wide.
func realRedis(t *testing.T, pool int) *Redis {
	t.Helper()
	url := os.Getenv("TRAILGLASS_REDIS_TEST_URL")
	if url == "" {
		t.Skip("TRAILGLASS_REDIS_TEST_URL not set")
	}
	r, err := OpenRedisWithOptions(t.Context(), url, RedisOptions{PoolSize: pool, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := r.Close(); err != nil {
			t.Error(err)
		}
	})
	if err := r.Ping(t.Context()); err != nil {
		t.Fatal(err)
	}
	if r.username != "" && realCommand(t, r, "ACL", "WHOAMI") != r.username {
		t.Fatal("unexpected Redis ACL identity")
	}
	return r
}

func realCommand(t *testing.T, r *Redis, args ...string) any {
	t.Helper()
	v, err := r.command(t.Context(), args...)
	if err != nil {
		t.Fatalf("%s: %v", args[0], err)
	}
	return v
}

func cleanupRedisKeys(t *testing.T, r *Redis, keys ...string) {
	t.Helper()
	t.Cleanup(func() {
		// t.Context is canceled before cleanup. The pool still bounds each command.
		if _, err := r.command(context.Background(), append([]string{"DEL"}, keys...)...); err != nil {
			t.Error(err)
		}
	})
}

func TestRealRedisNonces(t *testing.T) {
	r := realRedis(t, 4)
	nonce := rand.Text()
	key := "tg:nonce:" + digest("integration", nonce)
	cleanupRedisKeys(t, r, key)
	expires := time.Now().Add(500 * time.Millisecond)
	var wg sync.WaitGroup
	wins := make(chan bool, 16)
	for range cap(wins) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ok, err := r.Consume(t.Context(), "integration", nonce, expires)
			if err != nil {
				t.Error(err)
			}
			wins <- ok
		}()
	}
	wg.Wait()
	close(wins)
	n := 0
	for ok := range wins {
		if ok {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("got %d first consumers, want 1", n)
	}
	consume := func(want bool) {
		t.Helper()
		if ok, err := r.Consume(t.Context(), "integration", nonce, time.Now().Add(time.Minute)); err != nil || ok != want {
			t.Fatalf("Consume = %t, %v; want %t", ok, err, want)
		}
	}
	consume(false)
	eventually(t, func() bool { return realCommand(t, r, "EXISTS", key) == int64(0) })
	consume(true)
}

// Count actual server commands, including any accidental SCAN inside ChangesSince.
func scanCalls(t *testing.T, r *Redis) int64 {
	t.Helper()
	info, ok := realCommand(t, r, "INFO", "commandstats").(string)
	if !ok {
		t.Fatal("missing Redis command stats")
	}
	for line := range strings.Lines(strings.ToLower(info)) {
		if rest, ok := strings.CutPrefix(line, "cmdstat_scan:calls="); ok {
			raw, _, _ := strings.Cut(rest, ",")
			n, err := strconv.ParseInt(raw, 10, 64)
			if err != nil {
				t.Fatal(err)
			}
			return n
		}
	}
	return 0
}

func TestRealRedisRestrictionsAndDeltaSync(t *testing.T) {
	a, b := realRedis(t, 2), realRedis(t, 2)
	ctx := t.Context()
	if realCommand(t, a, "DBSIZE") != int64(0) {
		t.Fatal("requires an empty, exclusive Redis test database")
	}
	item := sample("block")
	item.Target.Ref = "test_" + rand.Text()
	key := item.key().redisKey()
	cleanupRedisKeys(t, a, key, seqKey, eventsKey)
	const interval = 40 * time.Millisecond
	start := func(r *Redis) *SyncedBlocks {
		s, err := NewSyncedBlocks(ctx, r, interval)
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
	replicaA, replicaB := start(a), start(b)
	scans := scanCalls(t, a)
	if scans < 2 {
		t.Fatal("initial snapshot scans missing")
	}
	wait := func(reason string, timeout time.Duration, ready func(SyncStats) bool) {
		t.Helper()
		deadline := time.Now().Add(timeout)
		for {
			if err := replicaA.Err(); err != nil {
				t.Fatal(err)
			}
			if err := replicaB.Err(); err != nil {
				t.Fatal(err)
			}
			stats := replicaB.SyncStats()
			block, ok := replicaB.Lookup(item.Target)
			if ready(stats) && ok == (reason != "") && block.Reason == reason {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("wanted reason %q, got %q, stats %+v", reason, block.Reason, stats)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	put := func(reason string) {
		t.Helper()
		item.Reason = reason
		if err := replicaA.Put(ctx, item); err != nil {
			t.Fatal(err)
		}
	}
	// Journal gaps and cursor resets must recover before the periodic
	// 60-tick full refresh could mask a missed delta.
	const prompt = 30 * interval
	put("first")
	wait("first", prompt, func(s SyncStats) bool { return s.DeltaSyncs >= 1 })
	put("updated")
	wait("updated", prompt, func(s SyncStats) bool { return s.DeltaSyncs >= 2 })
	if err := replicaA.Delete(ctx, item.Kind, item.Target); err != nil {
		t.Fatal(err)
	}
	wait("", prompt, func(s SyncStats) bool { return s.DeltaSyncs >= 3 && s.DeltaEvents >= 3 })
	idle := replicaB.SyncStats().IdlePolls
	wait("", prompt, func(s SyncStats) bool { return s.IdlePolls > idle })
	if s := replicaB.SyncStats(); s.FullSyncs != 1 || scanCalls(t, a) != scans {
		t.Fatalf("unexpected full scan: %+v", s)
	}

	// Run a burst atomically so neither replica can consume part of the
	// journal before the first missing event rolls off.
	item.Reason = "rolled"
	raw, err := json.Marshal(item)
	if err != nil {
		t.Fatal(err)
	}
	const burst = `local function put()
` + restrictionScript + `
end
for i=1,tonumber(ARGV[3]) do put() end
return redis.call('ZCARD',KEYS[3])`
	if realCommand(t, a, "EVAL", burst, "3", key, seqKey, eventsKey, string(raw), "60000", strconv.Itoa(journalSize+1)) != int64(journalSize) {
		t.Fatal("restriction journal did not roll over")
	}
	wait("rolled", prompt, func(s SyncStats) bool { return s.FullSyncs > 1 })
	full := replicaB.SyncStats().FullSyncs
	if realCommand(t, a, "DEL", key) != int64(1) {
		t.Fatal("missing restriction")
	}
	// An unjournaled deletion is visible only at the periodic snapshot.
	wait("", 100*interval, func(s SyncStats) bool { return s.FullSyncs > full })
	full = replicaB.SyncStats().FullSyncs
	put("before reset")
	wait("before reset", prompt, func(s SyncStats) bool { return s.DeltaSyncs >= 4 })
	// Refuse to flush if any unrelated key appeared, even between commands.
	const reset = `if redis.call('DBSIZE') == 3 and redis.call('EXISTS',unpack(KEYS)) == 3 then
  return redis.call('FLUSHDB')
end
return 0`
	if realCommand(t, a, "EVAL", reset, "3", key, seqKey, eventsKey) != simple("OK") {
		t.Fatal("database no longer isolated")
	}
	wait("", prompt, func(s SyncStats) bool { return s.FullSyncs > full })
}

func TestRealRedisConcurrentBudgets(t *testing.T) {
	r := realRedis(t, 8)
	ctx := t.Context()
	q := reservation()
	q.Tenant = rand.Text()
	q.MaxInflight = 4
	key := "tg:budget:" + q.key()
	cleanupRedisKeys(t, r, key, key+":previous")
	ledger := BudgetLedger{BudgetStore: r}
	// Hold all grants until all contenders have tried. Even on a single
	// CPU there must be exactly four successes and twelve refusals.
	var reserved, done sync.WaitGroup
	const workers = 16
	reserved.Add(workers)
	done.Add(workers)
	actuals := make(chan int64, workers)
	for i := range workers {
		go func() {
			defer done.Done()
			g, err := r.Reserve(ctx, q)
			reserved.Done()
			if err != nil || g.Degraded || g.Inflight > q.MaxInflight || !g.Allowed && g.Inflight != q.MaxInflight {
				t.Errorf("reserve: allowed=%t inflight=%d err=%v", g.Allowed, g.Inflight, err)
				return
			}
			if !g.Allowed {
				return
			}
			reserved.Wait()
			actual := int64(i + 1)
			actuals <- actual
			for range 2 {
				if _, err := ledger.Settle(ctx, g.Lease, actual); err != nil {
					t.Error(err)
				}
			}
		}()
	}
	done.Wait()
	close(actuals)
	if len(actuals) != q.MaxInflight {
		t.Fatalf("admitted %d, want %d", len(actuals), q.MaxInflight)
	}
	var sum int64
	for actual := range actuals {
		sum += actual
	}
	check := func(k string, used int64) {
		t.Helper()
		if realCommand(t, r, "HGET", k, "used") != strconv.FormatInt(used, 10) || realCommand(t, r, "HGET", k, "settled") != strconv.FormatInt(used, 10) || realCommand(t, r, "HGET", k, "inflight") != "0" {
			t.Fatalf("expected %d settled and no inflight", used)
		}
	}
	check(key, sum)
	reserve := func(used int64) BudgetLease {
		t.Helper()
		g, err := r.Reserve(ctx, q)
		if err != nil || !g.Allowed || g.Inflight != 1 || g.Used != used+q.Cost {
			t.Fatalf("reserve: used=%d inflight=%d err=%v", g.Used, g.Inflight, err)
		}
		return g.Lease
	}
	old := reserve(sum)
	// Move the server TTL into the settlement half without sleeping a minute.
	if realCommand(t, r, "PEXPIRE", key, milliseconds(q.Window/2)) != int64(1) {
		t.Fatal("missing budget")
	}
	current := reserve(0)
	if old.WindowID == current.WindowID {
		t.Fatal("window did not roll over")
	}
	settle := func(lease BudgetLease, actual, want int64, outcome SettlementOutcome) {
		t.Helper()
		if got, err := r.SettleBudget(ctx, lease, actual); err != nil || got.Used != want || got.Outcome != outcome {
			t.Fatalf("settle: got %+v, %v, want %d", got, err, want)
		}
	}
	settle(old, 7, sum+7, SettlementApplied)
	settle(old, 11, sum+7, SettlementAlreadyConsumed)
	settle(current, 3, 3, SettlementApplied)
	check(key+":previous", sum+7)
	check(key, 3)
	realCommand(t, r, "DEL", key+":previous")
	settle(old, 7, 0, SettlementExpired)
}

func TestRealRedisBudgetUpgrade(t *testing.T) {
	r := realRedis(t, 2)
	ledger := BudgetLedger{r}
	q := reservation()
	q.Tenant, q.Cost, q.Limit = rand.Text(), 250, 500
	key := "tg:budget:" + q.key()
	cleanupRedisKeys(t, r, key, key+":previous")
	reserve := func(want int64) BudgetLease {
		t.Helper()
		g, err := r.Reserve(t.Context(), q)
		if err != nil || !g.Allowed || g.Used != want {
			t.Fatalf("reserve: used=%d err=%v", g.Used, err)
		}
		return g.Lease
	}
	a := reserve(250)
	realCommand(t, r, "HDEL", key, "settled")
	b := reserve(500)
	if realCommand(t, r, "HGET", key, "settled") != "0" {
		t.Fatal("pending usage promoted on reserve")
	}
	if got, err := ledger.Settle(t.Context(), a, 250); err != nil || got != 250 {
		t.Fatal(got, err)
	}
	if g, err := r.Reserve(t.Context(), q); err != nil || g.Allowed || g.Used != 500 {
		t.Fatal(g, err)
	}
	// A legacy window can also arrive at settlement without a new grant.
	realCommand(t, r, "HDEL", key, "settled")
	for _, l := range []BudgetLease{a, b} {
		if got, err := ledger.Settle(t.Context(), l, 0); err != nil || got != 250 {
			t.Fatal(got, err)
		}
	}
	if realCommand(t, r, "HGET", key, "used") != "250" || realCommand(t, r, "HGET", key, "settled") != "250" {
		t.Fatal("lost delivered usage")
	}
}
