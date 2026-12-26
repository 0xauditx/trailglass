package store

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/0xauditx/trailglass/internal/enforce"
)

func TestKeyCreation(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private")
	path := filepath.Join(dir, "keys.json")
	type result struct {
		k   KeySet
		err error
	}
	results := make(chan result, 16)
	for range cap(results) {
		go func() { k, err := LoadOrCreateKeys(path); results <- result{k, err} }()
	}
	var first KeySet
	for i := range cap(results) {
		got := <-results
		if got.err != nil || !got.k.valid() {
			t.Fatal(got.err)
		}
		if i == 0 {
			first = got.k
		}
		if !reflect.DeepEqual(first, got.k) {
			t.Fatal("different key sets published")
		}
	}
	for name, mode := range map[string]os.FileMode{dir: 0700, path: 0600} {
		st, err := os.Stat(name)
		if err != nil || st.Mode().Perm() != mode {
			t.Fatal("invalid permissions", err)
		}
	}
	if reflect.DeepEqual(first, EphemeralKeys()) {
		t.Fatal("ephemeral keys reused")
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateKeys(link); err == nil {
		t.Fatal("accepted symlink")
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateKeys(path); err == nil {
		t.Fatal("accepted public keys")
	}
	first.PreviousPoWKeys = [][]byte{first.PoWKey}
	first.PreviousHoneySignKeys = map[string][]byte{"old": first.HoneySignKey}
	if err := publish(path, first); err != nil {
		t.Fatal(err)
	}
	if got, err := LoadOrCreateKeys(path); err != nil || !reflect.DeepEqual(first, got) {
		t.Fatal("rotation", err)
	}
	for _, corrupt := range []func(*KeySet){
		func(k *KeySet) { k.Version++ },
		func(k *KeySet) { k.NetworkKey = k.NetworkKey[:31] },
		func(k *KeySet) { k.PreviousPoWKeys = [][]byte{{1}} },
		func(k *KeySet) { k.PreviousHoneySignKeys = map[string][]byte{"old": nil} },
	} {
		bad := first
		corrupt(&bad)
		if err := publish(path, bad); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadOrCreateKeys(path); err == nil {
			t.Fatal("accepted corrupt keys")
		}
	}
}

func sample(kind string) Restriction {
	return Restriction{Target: enforce.Target{Tenant: "tenant", Scope: enforce.Network, Ref: "opaque"}, ExpiresAt: time.Now().UTC().Add(time.Minute), Reason: "manual", Kind: kind}
}
func reservation() BudgetReservation {
	return BudgetReservation{Tenant: "tenant", ScopeKey: "scope", RouteKey: "route", Window: time.Minute, Cost: 5, Limit: 100, MaxInflight: 4}
}

func TestFileSnapshot(t *testing.T) {
	dir := t.TempDir()
	ctx := t.Context()
	m, err := OpenFile(dir, 10)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	if _, err = OpenFile(dir, 10); err == nil {
		t.Fatal("second writer")
	}
	block, allow := sample("block"), sample("allowlist")
	for _, r := range []Restriction{block, allow} {
		if err = m.Put(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	var wg sync.WaitGroup
	for i := range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if ok, err := m.Consume(ctx, "tenant", fmt.Sprint(i), block.ExpiresAt); !ok || err != nil {
				t.Error("consume", err)
			}
		}()
	}
	wg.Wait()
	q := reservation()
	if g, err := m.Reserve(ctx, q); err != nil || !g.Allowed {
		t.Fatal(g, err)
	}
	// Verify durable nonces and restrictions before Close has flushed ephemeral budgets.
	path := filepath.Join(dir, "state.json")
	var disk snapshot
	if err = readPrivate(path, &disk); err != nil || len(disk.Nonces) != 6 || len(disk.Restrictions) != 2 {
		t.Fatal("incomplete snapshot", err)
	}
	if err = m.Close(); err != nil {
		t.Fatal(err)
	}
	if err = readPrivate(path, &disk); err != nil || len(disk.Budgets) != 1 {
		t.Fatal("budgets not persisted on close", err)
	}
	if _, err = OpenFile(dir, 1); !errors.Is(err, ErrCapacity) {
		t.Fatal(err)
	}
	m, err = OpenFile(dir, 10)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	rows, err := m.List(ctx)
	if err != nil || len(rows) != 2 || rows[0].Kind == rows[1].Kind {
		t.Fatal(rows, err)
	}
	for i := range 6 {
		if ok, err := m.Consume(ctx, "tenant", fmt.Sprint(i), block.ExpiresAt); err != nil || ok {
			t.Fatal("replay", err)
		}
	}
	if used, err := m.Settle(ctx, q.Tenant, q.ScopeKey, q.RouteKey, q.Window, 5, 2); err != nil || used != 2 {
		t.Fatal(used, err)
	}
	if err = m.Delete(ctx, block.Kind, block.Target); err != nil {
		t.Fatal(err)
	}
	if err = m.Close(); err != nil {
		t.Fatal(err)
	}
	m, err = OpenFile(dir, 10)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	if rows, err = m.List(ctx); err != nil || len(rows) != 1 || rows[0] != allow {
		t.Fatal(rows, err)
	}
}

func TestFileFailClosed(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	if err := os.WriteFile(path, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenFile(dir, 10); err == nil {
		t.Fatal("accepted incomplete snapshot")
	}
	m, err := OpenFile(t.TempDir(), 1)
	if err != nil {
		t.Fatal(err)
	}
	m.file.path = filepath.Join(dir, "missing", "state.json")
	if ok, err := m.Consume(t.Context(), "tenant", "nonce", time.Now().Add(time.Minute)); err == nil || ok {
		t.Fatal("acknowledged failed commit")
	}
	if _, err := m.List(t.Context()); err == nil {
		t.Fatal("served uncertain state")
	}
	if err := m.Close(); err == nil {
		t.Fatal("lost error")
	}
}

func TestMemoryCapacityExpiry(t *testing.T) {
	ctx := t.Context()
	m := NewMemory(2)
	r := sample("block")
	r.ExpiresAt = time.Now().Add(35 * time.Millisecond)
	if err := m.Put(ctx, r); err != nil {
		t.Fatal(err)
	}
	if ok, err := m.Consume(ctx, "a", "x", r.ExpiresAt); !ok || err != nil {
		t.Fatal(err)
	}
	if ok, err := m.Consume(ctx, "b", "x", r.ExpiresAt); ok || !errors.Is(err, ErrCapacity) {
		t.Fatal(err)
	}
	if ok, err := m.Consume(ctx, "a", "x", r.ExpiresAt); ok || err != nil {
		t.Fatal("evicted nonce", err)
	}
	if _, err := m.Reserve(ctx, reservation()); !errors.Is(err, ErrCapacity) {
		t.Fatal(err)
	}
	time.Sleep(time.Until(r.ExpiresAt))
	if rows, err := m.List(ctx); err != nil || len(rows) != 0 {
		t.Fatal(rows, err)
	}
	if ok, err := m.Consume(ctx, "a", "x", time.Now().Add(time.Minute)); !ok || err != nil {
		t.Fatal(err)
	}
	if _, err := m.Consume(ctx, "a", "y", r.ExpiresAt); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	if err := m.Put(ctx, r); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	if err := m.Delete(ctx, "other", r.Target); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	q := reservation()
	q.Cost = math.MaxInt64
	q.Limit = math.MaxInt64
	if g, err := m.Reserve(ctx, q); err != nil || !g.Allowed {
		t.Fatal(g, err)
	}
	q.Cost = 1
	if g, err := m.Reserve(ctx, q); err != nil || g.Allowed {
		t.Fatal("overflow", g, err)
	}
	if _, err := m.Settle(ctx, q.Tenant, q.ScopeKey, q.RouteKey, q.Window, 1, 2); !errors.Is(err, ErrSettlement) {
		t.Fatal(err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := m.List(canceled); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := m.List(ctx); !errors.Is(err, ErrClosed) {
		t.Fatal(err)
	}
}

type backend interface {
	NonceStore
	RestrictionStore
	BudgetStore
}

func exerciseConcurrent(t *testing.T, first, second backend) {
	t.Helper()
	ctx := t.Context()
	clients := []backend{first, second}
	exp := time.Now().Add(time.Minute)
	q := reservation()
	var consumed, grants atomic.Int32
	var wg sync.WaitGroup
	for i := range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := clients[i%2]
			if ok, err := c.Consume(ctx, "tenant", "nonce", exp); err != nil {
				t.Error(err)
			} else if ok {
				consumed.Add(1)
			}
			if g, err := c.Reserve(ctx, q); err != nil {
				t.Error(err)
			} else if g.Allowed {
				grants.Add(1)
			}
		}()
	}
	wg.Wait()
	if consumed.Load() != 1 || grants.Load() != 4 {
		t.Fatal(consumed.Load(), grants.Load())
	}
	if ok, err := second.Consume(ctx, "other", "nonce", exp); err != nil || !ok {
		t.Fatal("tenant isolation", err)
	}
	for i := range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := clients[i%2].Settle(ctx, q.Tenant, q.ScopeKey, q.RouteKey, q.Window, q.Cost, 2); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if _, err := first.Settle(ctx, q.Tenant, q.ScopeKey, q.RouteKey, q.Window, 5, 2); !errors.Is(err, ErrSettlement) {
		t.Fatal(err)
	}
	q.Limit = 12
	if g, err := first.Reserve(ctx, q); err != nil || g.Allowed || g.Used != 8 || g.Inflight != 0 {
		t.Fatal(g, err)
	}
	q.Cost = 4
	if g, err := second.Reserve(ctx, q); err != nil || !g.Allowed || g.Used != 12 || g.Inflight != 1 {
		t.Fatal(g, err)
	}
}

func TestConcurrentMemory(t *testing.T) {
	m := NewMemory(0)
	defer m.Close()
	exerciseConcurrent(t, m, m)
}

// mockRedis speaks RESP2 on loopback. Each connection must independently
// authenticate and select the database before using the shared data.
type mockRedis struct {
	addr           string
	mu             sync.Mutex
	kv             map[string]string
	expires        map[string]time.Time
	budgets        map[string]budget
	fault          atomic.Int32
	auth, selected atomic.Int32
}

func startRedis(t *testing.T) *mockRedis {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	m := &mockRedis{addr: listener.Addr().String(), kv: map[string]string{}, expires: map[string]time.Time{}, budgets: map[string]budget{}}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer c.Close()
				if err := c.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
					t.Error(err)
					return
				}
				authenticated, selected := false, false
				for {
					raw, err := readReply(c)
					if err != nil {
						return
					}
					var args []string
					for _, a := range raw.([]any) {
						args = append(args, a.(string))
					}
					var reply string
					switch {
					case reflect.DeepEqual(args, []string{"AUTH", "test:pass"}), reflect.DeepEqual(args, []string{"AUTH", "test@acl", "acl:pass"}):
						authenticated = true
						m.auth.Add(1)
						reply = "+OK\r\n"
					case authenticated && args[0] == "SELECT" && args[1] == "3":
						selected = true
						m.selected.Add(1)
						reply = "+OK\r\n"
					case !selected:
						reply = "-NOAUTH\r\n"
					case args[0] == "PING":
						reply = "+PONG\r\n"
					default:
						switch m.fault.Load() {
						case 1:
							time.Sleep(150 * time.Millisecond)
							return
						case 2:
							return
						case 3:
							reply = "$1048577\r\n"
						case 4:
							reply = "-ERR test:pass\r\n"
						default:
							reply = m.handle(args)
						}
					}
					if _, err = io.WriteString(c, reply); err != nil {
						return
					}
				}
			}()
		}
	}()
	t.Cleanup(func() {
		if err := listener.Close(); err != nil {
			t.Error(err)
		}
		wg.Wait()
	})
	return m
}

func bulk(s string) string { return fmt.Sprintf("$%d\r\n%s\r\n", len(s), s) }
func (m *mockRedis) handle(a []string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, exp := range m.expires {
		if time.Now().After(exp) {
			delete(m.kv, k)
			delete(m.expires, k)
		}
	}
	switch a[0] {
	case "SET":
		ms, err := strconv.Atoi(a[4])
		if err != nil || ms < 1 || a[3] != "PX" {
			return "-ERR TTL\r\n"
		}
		if len(a) == 6 && a[5] == "NX" && m.kv[a[1]] != "" {
			return "$-1\r\n"
		}
		m.kv[a[1]] = a[2]
		m.expires[a[1]] = time.Now().Add(time.Duration(ms) * time.Millisecond)
		return "+OK\r\n"
	case "DEL":
		if _, ok := m.kv[a[1]]; !ok {
			return ":0\r\n"
		}
		delete(m.kv, a[1])
		return ":1\r\n"
	case "SCAN":
		if a[1] == "0" {
			return "*2\r\n" + bulk("1") + "*0\r\n"
		}
		var keys []string
		for k := range m.kv {
			if strings.HasPrefix(k, strings.TrimSuffix(a[3], "*")) {
				keys = append(keys, bulk(k), bulk(k))
			}
		}
		return "*2\r\n" + bulk("0") + fmt.Sprintf("*%d\r\n", len(keys)) + strings.Join(keys, "")
	case "MGET":
		reply := fmt.Sprintf("*%d\r\n", len(a)-1)
		for _, k := range a[1:] {
			if s, ok := m.kv[k]; ok {
				reply += bulk(s)
			} else {
				reply += "$-1\r\n"
			}
		}
		return reply
	case "EVAL":
		if len(a) != 9 || a[1] != budgetScript || a[2] != "1" {
			return "-ERR script\r\n"
		}
		b := m.budgets[a[3]]
		if time.Now().After(b.ExpiresAt) {
			b = budget{}
		}
		delta, _ := strconv.ParseInt(a[5], 10, 64)
		threshold, _ := strconv.ParseInt(a[6], 10, 64)
		limit, _ := strconv.Atoi(a[7])
		ttl, _ := strconv.Atoi(a[8])
		allowed := 0
		if a[4] == "reserve" && b.Used <= threshold && (limit == 0 || b.Inflight < limit) {
			if b.ExpiresAt.IsZero() {
				b.ExpiresAt = time.Now().Add(time.Duration(ttl) * time.Millisecond)
			}
			b.Inflight++
			allowed = 1
		} else if a[4] == "settle" && b.Inflight > 0 && b.Used >= threshold {
			b.Inflight--
			allowed = 1
		}
		if allowed == 1 {
			b.Used += delta
			m.budgets[a[3]] = b
		}
		return fmt.Sprintf("*3\r\n:%d\r\n", allowed) + bulk(strconv.FormatInt(b.Used, 10)) + bulk(strconv.Itoa(b.Inflight))
	}
	return "-ERR command\r\n"
}

func (m *mockRedis) client(t *testing.T) *Redis {
	t.Helper()
	r, err := OpenRedis(t.Context(), "redis://:test%3Apass@"+m.addr+"/3", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := r.Close(); err != nil {
			t.Error(err)
		}
	})
	return r
}

func TestRedisConcurrent(t *testing.T) {
	m := startRedis(t)
	a, b := m.client(t), m.client(t)
	exerciseConcurrent(t, a, b)
	if m.auth.Load() < 2 || m.auth.Load() > 16 || m.selected.Load() != m.auth.Load() {
		t.Fatal("pool or handshake")
	}
}

func eventually(t *testing.T, condition func() bool) {
	t.Helper()
	end := time.Now().Add(time.Second)
	for !condition() {
		if time.Now().After(end) {
			t.Fatal("change not propagated")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestRedisRestrictions(t *testing.T) {
	m := startRedis(t)
	a, b := m.client(t), m.client(t)
	ctx := t.Context()
	block, allow := sample("block"), sample("allowlist")
	if err := a.Put(ctx, block); err != nil {
		t.Fatal(err)
	}
	if rows, err := b.List(ctx); err != nil || len(rows) != 1 || rows[0] != block {
		t.Fatal(rows, err)
	}
	synced := func(r *Redis) *SyncedBlocks {
		s, err := NewSyncedBlocks(ctx, r, 15*time.Millisecond)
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
	x, y := synced(a), synced(b)
	if !x.IsBlocked(block.Target) || !y.IsBlocked(block.Target) {
		t.Fatal("initial sync")
	}
	if err := x.Put(ctx, allow); err != nil || !x.IsAllowlisted(allow.Target) {
		t.Fatal("local admission", err)
	}
	eventually(t, func() bool { return y.IsAllowlisted(allow.Target) })
	if err := y.Delete(ctx, block.Kind, block.Target); err != nil || y.IsBlocked(block.Target) {
		t.Fatal("local deletion", err)
	}
	eventually(t, func() bool { return !x.IsBlocked(block.Target) })
	if !x.IsAllowlisted(allow.Target) {
		t.Fatal("lost allowlist")
	}
	if err := x.Close(); err != nil {
		t.Fatal(err)
	}
	if err := x.Put(ctx, block); !errors.Is(err, ErrClosed) {
		t.Fatal(err)
	}
}

func TestRedisErrors(t *testing.T) {
	for _, raw := range []string{"http://example.invalid:80", "redis://", "redis://example.invalid:0", "redis://example.invalid:6379/abc", "redis://user@example.invalid:6379"} {
		if _, err := OpenRedis(t.Context(), raw, 0); !errors.Is(err, ErrInvalid) {
			t.Fatal(err)
		}
	}
	m := startRedis(t)
	if _, err := OpenRedis(t.Context(), "redis://:wrong@"+m.addr+"/3", time.Second); err == nil {
		t.Fatal("bad auth accepted")
	}
	r := m.client(t)
	r.timeout = 50 * time.Millisecond
	for _, fault := range []int32{1, 2, 3, 4} {
		m.fault.Store(fault)
		start := time.Now()
		ok, err := r.Consume(t.Context(), "tenant", "nonce", start.Add(time.Minute))
		if err == nil || ok || strings.Contains(err.Error(), "test:pass") || time.Since(start) > time.Second {
			t.Fatal("unsafe error", fault, err)
		}
	}
	if g, err := r.Reserve(t.Context(), reservation()); err == nil || g.Allowed || !g.Degraded {
		t.Fatal(g, err)
	}
	m.fault.Store(0)
	if err := r.Ping(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	if err := r.Ping(t.Context()); !errors.Is(err, ErrClosed) {
		t.Fatal(err)
	}
}
func TestRESPBounds(t *testing.T) {
	for _, s := range []string{"!oops\r\n", "*9999999\r\n", "$-2\r\n", "$1048576\r\n", "$1\r\nx!\n", "*1\r\n*1\r\n*1\r\n:1\r\n", "+OK\n", "*2\r\n$600000\r\n" + strings.Repeat("x", 600000) + "\r\n$600000\r\n"} {
		if _, err := readReply(strings.NewReader(s)); err == nil {
			t.Fatal("accepted invalid RESP")
		}
	}
}

type slowStore struct {
	*Memory
	started, release chan struct{}
}

func (s *slowStore) Put(ctx context.Context, r Restriction) error {
	close(s.started)
	select {
	case <-s.release:
		return s.Memory.Put(ctx, r)
	case <-ctx.Done():
		return ctx.Err()
	}
}

func TestSyncDuringSlowWrite(t *testing.T) {
	src := &slowStore{NewMemory(5), make(chan struct{}), make(chan struct{})}
	defer src.Close()
	ctx := t.Context()
	s, err := NewSyncedBlocks(ctx, src, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	r := sample("block")
	if err = s.Put(ctx, r); err != nil {
		t.Fatal(err)
	}
	select {
	case <-src.started:
	case <-time.After(time.Second):
		t.Fatal("no write")
	}
	start := time.Now()
	if !s.IsBlocked(r.Target) || s.Delete(ctx, r.Kind, r.Target) != nil || s.IsBlocked(r.Target) || time.Since(start) > 25*time.Millisecond {
		t.Fatal("blocked on I/O")
	}
	close(src.release)
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	if rows, err := src.List(ctx); err != nil || len(rows) != 0 {
		t.Fatal("stale write", rows, err)
	}
}

func TestStoreExpiry(t *testing.T) {
	m := startRedis(t)
	for name, db := range map[string]backend{"memory": NewMemory(3), "redis": m.client(t)} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			defer db.Close()
			q := reservation()
			q.Window = 80 * time.Millisecond
			if g, err := db.Reserve(ctx, q); err != nil || !g.Allowed {
				t.Fatal(g, err)
			}
			item := sample("block")
			item.ExpiresAt = time.Now().Add(q.Window)
			if err := db.Put(ctx, item); err != nil {
				t.Fatal(err)
			}
			if ok, err := db.Consume(ctx, "tenant", "nonce", item.ExpiresAt); err != nil || !ok {
				t.Fatal(err)
			}
			time.Sleep(q.Window + 5*time.Millisecond)
			if rows, err := db.List(ctx); err != nil || len(rows) != 0 {
				t.Fatal("expired block returned", err)
			}
			if _, err := db.Settle(ctx, q.Tenant, q.ScopeKey, q.RouteKey, q.Window, q.Cost, 2); !errors.Is(err, ErrSettlement) {
				t.Fatal("settled expired reservation", err)
			}
			if g, err := db.Reserve(ctx, q); err != nil || g.Inflight != 1 || g.Used != q.Cost {
				t.Fatal(g, err)
			}
			if ok, err := db.Consume(ctx, "tenant", "nonce", time.Now().Add(time.Minute)); err != nil || !ok {
				t.Fatal("nonce never expired", err)
			}
		})
	}
}

func TestCacheKeepsLastSnapshot(t *testing.T) {
	server := startRedis(t)
	client := server.client(t)
	ctx := t.Context()
	block := sample("block")
	if err := client.Put(ctx, block); err != nil {
		t.Fatal(err)
	}
	s, err := NewSyncedBlocks(ctx, client, 10*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	server.fault.Store(4)
	eventually(t, func() bool { return s.Err() != nil })
	if !s.IsBlocked(block.Target) {
		t.Fatal("lost block on remote failure")
	}
	if err = s.Put(ctx, sample("allowlist")); err != nil {
		t.Fatal(err)
	}
	if rows, err := s.List(ctx); err != nil || len(rows) != 2 {
		t.Fatal("missing local update", err)
	}
	if err = s.Delete(ctx, block.Kind, block.Target); err != nil {
		t.Fatal(err)
	}
	if rows, err := s.List(ctx); err != nil || len(rows) != 1 || rows[0].Kind != "allowlist" {
		t.Fatal("stale local view", err)
	}
	server.fault.Store(0)
	eventually(t, func() bool { return s.Err() == nil })
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	if rows, err := client.List(ctx); err != nil || len(rows) != 1 || rows[0].Kind != "allowlist" {
		t.Fatal("incomplete flush", err)
	}
}

func TestRedisAuthForms(t *testing.T) {
	m := startRedis(t)
	for _, user := range []string{":test%3Apass", "test%40acl:acl%3Apass"} {
		db, err := OpenRedis(t.Context(), "redis://"+user+"@"+m.addr+"/3", time.Second)
		if err != nil {
			t.Fatal(err)
		}
		if err = db.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if m.auth.Load() != 2 || m.selected.Load() != 2 {
		t.Fatal("expected AUTH followed by SELECT for both connections")
	}
	for _, scheme := range []string{"redis", "rediss"} {
		for _, user := range []string{"", "user", "user:", ":"} {
			if _, err := OpenRedis(t.Context(), scheme+"://"+user+"@"+m.addr+"/3", time.Second); !errors.Is(err, ErrInvalid) {
				t.Fatal("empty password accepted")
			}
		}
	}
}
