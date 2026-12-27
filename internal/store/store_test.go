package store

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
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
	g, err := m.Reserve(ctx, q)
	if err != nil || !g.Allowed {
		t.Fatal(g, err)
	}
	// Every admitted lease must be recoverable before Close.
	path := filepath.Join(dir, "state.json")
	var disk snapshot
	if err = readPrivate(path, &disk); err != nil || len(disk.Nonces) != 6 || len(disk.Restrictions) != 2 || disk.Budgets[q.key()].Pending[g.Lease.ID] != q.Cost {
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
	if used, err := (BudgetLedger{m}).Settle(ctx, g.Lease, 2); err != nil || used != 2 {
		t.Fatal(used, err)
	}
	disk = snapshot{}
	if err := readPrivate(path, &disk); err != nil || disk.Budgets[q.key()].Used != 2 || len(disk.Budgets[q.key()].Pending) != 0 {
		t.Fatal("settlement not committed", err)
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
	g, err := m.Reserve(ctx, q)
	if err != nil || !g.Allowed {
		t.Fatal(g, err)
	}
	q.Cost = 1
	if g, err := m.Reserve(ctx, q); err != nil || g.Allowed {
		t.Fatal("overflow", g, err)
	}
	bad := g.Lease
	bad.Reserved = 1
	if _, err := (BudgetLedger{m}).Settle(ctx, bad, 2); !errors.Is(err, ErrSettlement) {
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
	var consumed atomic.Int32
	grants := make(chan BudgetLease, 32)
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
				grants <- g.Lease
			}
		}()
	}
	wg.Wait()
	if consumed.Load() != 1 || len(grants) != 4 {
		t.Fatal(consumed.Load(), len(grants))
	}
	if ok, err := second.Consume(ctx, "other", "nonce", exp); err != nil || !ok {
		t.Fatal("tenant isolation", err)
	}
	close(grants)
	var leases []BudgetLease
	for l := range grants {
		leases = append(leases, l)
	}
	for i := range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := (BudgetLedger{clients[i%2]}).Settle(ctx, leases[(i/2)%4], 2); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if used, err := (BudgetLedger{first}).Settle(ctx, leases[0], 77); err != nil || used != 8 {
		t.Fatal("duplicate changed usage", used, err)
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

func TestConcurrentFile(t *testing.T) {
	m, err := OpenFile(t.TempDir(), 16)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	exerciseConcurrent(t, m, m)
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
	journal        mockJournal
	fault          atomic.Int32
	auth, selected atomic.Int32
	waiting        chan struct{}
	release        chan struct{}
}

func startRedis(t *testing.T) *mockRedis {
	t.Helper()
	return startRedisServer(t, nil)
}

func startRedisServer(t *testing.T, cfg *tls.Config) *mockRedis {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if cfg != nil {
		listener = tls.NewListener(listener, cfg)
	}
	m := &mockRedis{addr: listener.Addr().String(), kv: map[string]string{}, expires: map[string]time.Time{}, budgets: map[string]budget{}}
	m.waiting, m.release = make(chan struct{}, 128), make(chan struct{})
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
						case 5:
							m.waiting <- struct{}{}
							select {
							case <-m.release:
								reply = m.handle(args)
							case <-t.Context().Done():
								return
							}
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
	if reply := m.handleJournal(a); reply != "" {
		return reply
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
		if len(a) < 12 || a[1] != budgetScript || a[2] != "2" || a[4] != a[3]+":previous" {
			return "-ERR script\r\n"
		}
		now := time.Now()
		for key, b := range m.budgets {
			if !now.Before(b.ExpiresAt.Add(b.Window)) {
				delete(m.budgets, key)
			}
		}
		key, prev, op := a[3], a[4], a[5]
		delta, _ := strconv.ParseInt(a[6], 10, 64)
		threshold, _ := strconv.ParseInt(a[7], 10, 64)
		limit, _ := strconv.Atoi(a[8])
		ttl, _ := strconv.Atoi(a[9])
		id, window := a[10], a[11]
		b := m.budgets[key]
		allowed := 1
		switch op {
		case "reserve", "check":
			if b.WindowID != "" && !now.Before(b.ExpiresAt) {
				if op == "reserve" {
					m.budgets[prev] = b
					delete(m.budgets, key)
				}
				b = budget{}
			}
			if b.Used > threshold || limit != 0 && b.Inflight >= limit {
				allowed = 0
			} else if op == "check" {
				return "*4\r\n:0\r\n" + bulk(strconv.FormatInt(b.Used, 10)) + bulk(strconv.Itoa(b.Inflight)) + bulk("")
			} else {
				if b.WindowID == "" {
					b.WindowID, b.Window = window, time.Duration(ttl)*time.Millisecond
					b.ExpiresAt, b.Pending = now.Add(b.Window), make(map[string]int64)
				}
				b.Pending[id] = delta
				b.Used += delta
				b.Inflight++
				m.budgets[key] = b
			}
		case "settle":
			if len(a) != 13 || a[12] != strconv.FormatInt(delta+threshold, 10) {
				return "-ERR settle\r\n"
			}
			if b.WindowID != window {
				key, b = prev, m.budgets[prev]
			}
			outcome := "already_consumed"
			if b.WindowID != window {
				b = budget{}
				outcome = "expired"
			} else if reserved, ok := b.Pending[id]; ok {
				if reserved != threshold {
					outcome = "error"
				} else {
					outcome = "applied"
					delete(b.Pending, id)
					b.Used += delta
					b.Settled += delta + reserved
					b.Inflight--
					m.budgets[key] = b
				}
			}
			return "*2\r\n" + bulk(outcome) + bulk(strconv.FormatInt(b.Settled, 10))
		default:
			return "-ERR operation\r\n"
		}
		if (op == "reserve" || op == "check") && allowed == 0 {
			remaining := max(0, b.ExpiresAt.Sub(now).Milliseconds())
			return "*5\r\n:0\r\n" + bulk(strconv.FormatInt(b.Used, 10)) + bulk(strconv.Itoa(b.Inflight)) + bulk("") + fmt.Sprintf(":%d\r\n", remaining)
		}
		return fmt.Sprintf("*4\r\n:%d\r\n", allowed) + bulk(strconv.FormatInt(b.Used, 10)) + bulk(strconv.Itoa(b.Inflight)) + bulk(b.WindowID)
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

func TestRedisMTLS(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	issue := func(serial int64, parent *x509.Certificate, signer *ecdsa.PrivateKey, usage x509.ExtKeyUsage) (*x509.Certificate, *ecdsa.PrivateKey) {
		t.Helper()
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		cert := &x509.Certificate{
			SerialNumber: big.NewInt(serial), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
			BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature,
		}
		if parent == nil {
			cert.IsCA, cert.KeyUsage = true, x509.KeyUsageCertSign
			parent, signer = cert, key
		} else {
			cert.ExtKeyUsage = []x509.ExtKeyUsage{usage}
			if usage == x509.ExtKeyUsageServerAuth {
				cert.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
			}
		}
		der, err := x509.CreateCertificate(rand.Reader, cert, parent, &key.PublicKey, signer)
		if err != nil {
			t.Fatal(err)
		}
		cert, err = x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return cert, key
	}
	ca, caKey := issue(1, nil, nil, 0)
	server, serverKey := issue(2, ca, caKey, x509.ExtKeyUsageServerAuth)
	client, clientKey := issue(3, ca, caKey, x509.ExtKeyUsageClientAuth)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	m := startRedisServer(t, &tls.Config{
		MinVersion: tls.VersionTLS12, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots,
		Certificates: []tls.Certificate{{Certificate: [][]byte{server.Raw}, PrivateKey: serverKey}},
	})
	raw := "rediss://:test%3Apass@" + m.addr + "/3"
	key, err := x509.MarshalECPrivateKey(clientKey)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw})
	caFile := write("ca.pem", caPEM)
	certFile := write("client.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: client.Raw}))
	keyFile := write("client.key", pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: key}))
	for name, opts := range map[string]RedisOptions{
		"no trust":            {TLSCertFile: certFile, TLSKeyFile: keyFile},
		"no client":           {CAFile: caFile},
		"missing key":         {CAFile: caFile, TLSCertFile: certFile},
		"missing certificate": {CAFile: caFile, TLSKeyFile: keyFile},
		"bad key":             {CAFile: caFile, TLSCertFile: certFile, TLSKeyFile: caFile},
		"invalid CA":          {CAFile: write("invalid.pem", []byte("invalid")), TLSCertFile: certFile, TLSKeyFile: keyFile},
		"oversized CA":        {CAFile: write("large.pem", append(caPEM, make([]byte, 1<<20)...)), TLSCertFile: certFile, TLSKeyFile: keyFile},
	} {
		t.Run(name, func(t *testing.T) {
			opts.Timeout = 2 * time.Second
			if db, err := OpenRedisWithOptions(t.Context(), raw, opts); err == nil {
				db.Close()
				t.Fatal("invalid TLS setup accepted")
			}
		})
	}
	db, err := OpenRedisWithOptions(t.Context(), raw, RedisOptions{
		Timeout: 2 * time.Second, CAFile: caFile, TLSCertFile: certFile, TLSKeyFile: keyFile,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if db.tlsConfig.MinVersion != tls.VersionTLS12 || db.tlsConfig.ServerName != "127.0.0.1" || m.selected.Load() != 1 {
		t.Fatal("expected verified TLS connection with AUTH and SELECT")
	}
	if err := db.Ping(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestRedisOptions(t *testing.T) {
	m := startRedis(t)
	raw := "redis://:test%3Apass@" + m.addr + "/3"
	for _, opts := range []RedisOptions{
		{Timeout: -1}, {PoolSize: -1}, {PoolSize: 129}, {CircuitFailures: -1}, {CircuitFailures: 1001},
		{CircuitCooldown: -1}, {CAFile: "ca.pem"}, {TLSCertFile: "cert.pem", TLSKeyFile: "client.key"},
	} {
		if _, err := OpenRedisWithOptions(t.Context(), raw, opts); !errors.Is(err, ErrInvalid) {
			t.Fatal("invalid Redis options accepted", opts, err)
		}
	}
	r, err := OpenRedis(t.Context(), raw, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if cap(r.slots) != 8 || r.timeout != 50*time.Millisecond || r.failureLimit != 5 || r.cooldown != 5*time.Second {
		t.Fatal("wrong defaults")
	}
}

func (m *mockRedis) waitForCommands(t *testing.T, n int) {
	t.Helper()
	timer := time.NewTimer(time.Second)
	defer timer.Stop()
	for i := range n {
		select {
		case <-m.waiting:
		case <-timer.C:
			t.Fatalf("only %d of %d commands reached Redis", i, n)
		}
	}
}

func TestRedisPoolSize(t *testing.T) {
	const size = 16
	m := startRedis(t)
	r, err := OpenRedisWithOptions(t.Context(), "redis://:test%3Apass@"+m.addr+"/3", RedisOptions{Timeout: 2 * time.Second, PoolSize: size})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	m.fault.Store(5)
	done := make(chan error, size)
	for i := range size {
		go func() {
			_, err := r.Consume(t.Context(), "tenant", strconv.Itoa(i), time.Now().Add(time.Minute))
			done <- err
		}()
	}
	m.waitForCommands(t, size)
	if m.selected.Load() != size || r.Stats().Commands != 1 {
		t.Fatal("expected 16 in-flight commands after startup PING")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if err := r.Ping(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("pool limit did not bound admission", err)
	}
	close(m.release)
	for range size {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		_ = r.Stats()
	}
	if s := r.Stats(); s.Commands != size+2 || s.Errors != 1 || s.CircuitOpen || s.TotalLatencyNS == 0 {
		t.Fatal(s)
	}
}

func TestRedisCircuit(t *testing.T) {
	m := startRedis(t)
	opts := RedisOptions{Timeout: time.Second, CircuitFailures: 2, CircuitCooldown: 80 * time.Millisecond}
	r, err := OpenRedisWithOptions(t.Context(), "redis://:test%3Apass@"+m.addr+"/3", opts)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	consume := func(ctx context.Context) error {
		_, err := r.Consume(ctx, "tenant", "nonce", time.Now().Add(time.Minute))
		return err
	}
	m.fault.Store(1)
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Millisecond)
	defer cancel()
	var timeout net.Error
	if err := consume(ctx); !errors.As(err, &timeout) || !timeout.Timeout() || r.Stats().CircuitOpen {
		t.Fatal("expected one timeout", err)
	}
	m.fault.Store(2)
	if err := consume(t.Context()); !errors.Is(err, io.EOF) || !r.Stats().CircuitOpen {
		t.Fatal("connection loss did not trip circuit", err)
	}
	start := time.Now()
	err = r.Ping(t.Context())
	if elapsed := time.Since(start); !errors.Is(err, ErrCircuitOpen) || elapsed >= 5*time.Millisecond {
		t.Fatal("did not fail fast", elapsed, err)
	}
	time.Sleep(opts.CircuitCooldown)
	m.fault.Store(5)
	probe := make(chan error, 1)
	go func() { probe <- consume(t.Context()) }()
	m.waitForCommands(t, 1)
	if err := r.Ping(t.Context()); !errors.Is(err, ErrCircuitOpen) || !r.Stats().CircuitOpen {
		t.Fatal("second probe admitted", err)
	}
	close(m.release)
	if err := <-probe; err != nil {
		t.Fatal(err)
	}
	if s := r.Stats(); s.CircuitOpen || s.CircuitTrips != 1 || s.Commands != 6 || s.Errors != 4 || s.TotalLatencyNS == 0 {
		t.Fatal(s)
	}
	if err := r.Ping(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestRedisCircuitReopen(t *testing.T) {
	m := startRedis(t)
	opts := RedisOptions{Timeout: time.Second, CircuitFailures: 1, CircuitCooldown: 80 * time.Millisecond}
	r, err := OpenRedisWithOptions(t.Context(), "redis://:test%3Apass@"+m.addr+"/3", opts)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	consume := func() error {
		_, err := r.Consume(t.Context(), "tenant", "nonce", time.Now().Add(time.Minute))
		return err
	}
	for _, fault := range []int32{3, 4} {
		m.fault.Store(fault)
		if err := consume(); err == nil || r.Stats().CircuitOpen {
			t.Fatal("protocol or command rejection affected circuit", err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if !errors.Is(r.Ping(ctx), context.Canceled) || r.Stats().CircuitOpen {
		t.Fatal("caller cancellation affected circuit")
	}
	m.fault.Store(5)
	late := make(chan error, 1)
	go func() { late <- consume() }()
	m.waitForCommands(t, 1)
	m.fault.Store(2)
	if err := consume(); !errors.Is(err, io.EOF) || !r.Stats().CircuitOpen {
		t.Fatal("expected trip", err)
	}
	close(m.release)
	if err := <-late; err != nil || !r.Stats().CircuitOpen {
		t.Fatal("late success closed circuit", err)
	}
	time.Sleep(opts.CircuitCooldown)
	if err := consume(); !errors.Is(err, io.EOF) || r.Stats().CircuitTrips != 2 {
		t.Fatal("failed probe did not reopen circuit", err)
	}
	if err := r.Ping(t.Context()); !errors.Is(err, ErrCircuitOpen) {
		t.Fatal("missing cooldown after failed probe", err)
	}
	time.Sleep(opts.CircuitCooldown)
	if err := r.Ping(t.Context()); err != nil || r.Stats().CircuitOpen {
		t.Fatal("probe did not restore service", err)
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
			g, err := db.Reserve(ctx, q)
			if err != nil || !g.Allowed {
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
			time.Sleep(2*q.Window + 5*time.Millisecond)
			if rows, err := db.List(ctx); err != nil || len(rows) != 0 {
				t.Fatal("expired block returned", err)
			}
			if used, err := (BudgetLedger{db}).Settle(ctx, g.Lease, 2); err != nil || used != 0 {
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

// Move the first-grant deadline under the backend lock instead of racing a
// wall-clock sleep against file syncs and RESP round trips under -race.
func TestBudgetWindowIsolation(t *testing.T) {
	for _, name := range []string{"memory", "file", "redis"} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			q := reservation()
			var db BudgetStore
			var local *Memory
			var server *mockRedis
			dir := t.TempDir()
			open := func() *Memory {
				m, err := OpenFile(dir, 8)
				if err != nil {
					t.Fatal(err)
				}
				return m
			}
			switch name {
			case "redis":
				server = startRedis(t)
				db = server.client(t)
			case "file":
				local = open()
				db = local
			case "memory":
				local = NewMemory(8)
				db = local
			}
			defer func() {
				if err := db.Close(); err != nil {
					t.Error(err)
				}
			}()
			reopen := func() {
				if name == "file" {
					if err := db.Close(); err != nil {
						t.Fatal(err)
					}
					local = open()
					db = local
				}
			}
			moveEnd := func(offset time.Duration) {
				end := time.Now().Add(offset)
				if local != nil {
					local.mu.Lock()
					defer local.mu.Unlock()
					b := local.budgets[q.key()]
					b.ExpiresAt = end
					local.budgets[q.key()] = b
					local.trackExpiry(end)
				} else {
					server.mu.Lock()
					defer server.mu.Unlock()
					k := "tg:budget:" + q.key()
					b := server.budgets[k]
					b.ExpiresAt = end
					server.budgets[k] = b
				}
			}
			reserve := func(used int64, inflight int) BudgetLease {
				t.Helper()
				g, err := db.Reserve(ctx, q)
				if err != nil || !g.Allowed || g.Used != used || g.Inflight != inflight ||
					!g.Lease.valid() || g.Lease.Key != q.key() || g.Lease.Reserved != q.Cost || g.Lease.Window != q.Window {
					t.Fatal("wrong reservation", g, err)
				}
				return g.Lease
			}
			settle := func(l BudgetLease, actual, want int64, outcome SettlementOutcome) {
				t.Helper()
				if used, err := db.SettleBudget(ctx, l, actual); err != nil || used.Used != want || used.Outcome != outcome {
					t.Fatal("settled usage", used, "want", want, err)
				}
			}
			first := reserve(5, 1)
			moveEnd(time.Second)
			late := reserve(10, 2)
			if first.ID == late.ID || first.WindowID != late.WindowID {
				t.Fatal("expected distinct leases in the same window")
			}
			moveEnd(-time.Second)
			next := reserve(5, 1)
			if next.WindowID == late.WindowID {
				t.Fatal("window did not rotate")
			}
			reopen()
			settle(late, 9, 9, SettlementApplied)
			reopen()
			settle(late, 0, 9, SettlementAlreadyConsumed)
			settle(first, 1, 10, SettlementApplied)
			reserve(10, 2)
			settle(next, 2, 2, SettlementApplied)
			settle(next, 99, 2, SettlementAlreadyConsumed)
			reserve(12, 2)
			moveEnd(-time.Second)
			reserve(5, 1)
			settle(first, 1, 0, SettlementExpired)
		})
	}
}

func TestBudgetDenialReasonAndWindow(t *testing.T) {
	for name, db := range map[string]BudgetStore{"memory": NewMemory(8), "redis": startRedis(t).client(t)} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			q := reservation()
			q.MaxInflight, q.Limit = 1, 10
			q.CheckOnly = true
			if g, err := db.Reserve(ctx, q); err != nil || g.Allowed || g.Lease.ID != "" || g.Reason != "" {
				t.Fatal("check created a reservation", g, err)
			}
			q.CheckOnly = false
			start := time.Now()
			g, err := db.Reserve(ctx, q)
			if err != nil || !g.Allowed || g.Reason != "" || g.RetryAfter != 0 {
				t.Fatal(g, err)
			}
			end := time.Now()
			if g, err = db.Reserve(ctx, q); err != nil || g.Allowed || g.Reason != DeniedInflight || g.RetryAfter != time.Second {
				t.Fatal(g, err)
			}
			q.Cost = 11
			if g, err = db.Reserve(ctx, q); err != nil || g.Allowed || g.Reason != DeniedRequestTooLarge || g.RetryAfter != 0 {
				t.Fatal(g, err)
			}
			q.Cost = 6
			time.Sleep(15 * time.Millisecond)
			before := time.Now()
			g, err = db.Reserve(ctx, q)
			if err != nil || g.Allowed || g.Reason != DeniedBudget || g.RetryAfter < q.Window-time.Since(start)-time.Millisecond || g.RetryAfter > end.Add(q.Window).Sub(before)+time.Millisecond {
				t.Fatal("admission TTL includes grace or was refreshed", g, err)
			}
			q.CheckOnly = true
			if check, err := db.Reserve(ctx, q); err != nil || check.Reason != DeniedBudget || check.RetryAfter > g.RetryAfter || check.Inflight != 1 || check.Used != 5 {
				t.Fatal("inconsistent read-only denial", check, err)
			}
		})
	}
}

func TestFileGroupCommit(t *testing.T) {
	dir := t.TempDir()
	m, err := OpenFile(dir, 128)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	const clients = 32
	ctx := t.Context()
	q := reservation()
	q.MaxInflight, q.Limit = clients, clients*q.Cost
	var grants [clients]BudgetGrant
	var publications atomic.Int32
	// Hold each wave's first publication until every peer has queued. This
	// makes the expected two publications independent of scheduler speed.
	wave := func(apply func(int) error) {
		t.Helper()
		release := make(chan struct{})
		unblock := sync.OnceFunc(func() { close(release) })
		defer unblock()
		baseline := publications.Load()
		m.file.publish = func(path string, v any) error {
			if publications.Add(1) == baseline+1 {
				<-release
			}
			return publish(path, v)
		}
		results := make(chan error, clients)
		go func() { results <- apply(0) }()
		eventually(t, func() bool { return publications.Load() == baseline+1 })
		for i := 1; i < clients; i++ {
			go func() { results <- apply(i) }()
		}
		eventually(t, func() bool { return len(m.file.queue) == clients-1 })
		if len(results) != 0 {
			t.Fatal("acknowledged before publish")
		}
		unblock()
		for range clients {
			if err := <-results; err != nil {
				t.Fatal(err)
			}
		}
		if got := publications.Load() - baseline; got != 2 {
			t.Fatalf("got %d publications for %d operations", got, clients)
		}
	}
	wave(func(i int) error {
		g, err := m.Reserve(ctx, q)
		if err == nil && !g.Allowed {
			return errors.New("unexpected denial")
		}
		grants[i] = g
		return err
	})
	// Recover only the last published file, without calling Close on the
	// original writer or granting it another opportunity to flush.
	recoverDisk := func() *Memory {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(dir, "state.json"))
		if err != nil {
			t.Fatal(err)
		}
		dst := t.TempDir()
		if err := os.WriteFile(filepath.Join(dst, "state.json"), data, 0600); err != nil {
			t.Fatal(err)
		}
		db, err := OpenFile(dst, 128)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := db.Close(); err != nil {
				t.Error(err)
			}
		})
		return db
	}
	recovered := recoverDisk()
	for _, g := range grants {
		if recovered.budgets[q.key()].Pending[g.Lease.ID] != q.Cost {
			t.Fatal("missing durable lease")
		}
	}
	wave(func(i int) error {
		_, err := (BudgetLedger{m}).Settle(ctx, grants[i].Lease, 2)
		return err
	})
	after := recoverDisk()
	b := after.budgets[q.key()]
	if b.Used != 2*clients || b.Inflight != 0 || len(b.Pending) != 0 {
		t.Fatal("incomplete settlement", b)
	}
	if used, err := (BudgetLedger{after}).Settle(ctx, grants[0].Lease, 100); err != nil || used != b.Used {
		t.Fatal(used, err)
	}
}

func TestFileCommitCancellationCloseAndFailure(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(fmt.Sprint("failure=", fail), func(t *testing.T) {
			ctx := t.Context()
			dir := t.TempDir()
			m, err := OpenFile(dir, 64)
			if err != nil {
				t.Fatal(err)
			}
			defer m.Close()
			release := make(chan struct{})
			unblock := sync.OnceFunc(func() { close(release) })
			defer unblock()
			started := make(chan struct{})
			failure := errors.New("sync failed")
			calls := 0
			m.file.publish = func(path string, v any) error {
				calls++
				if calls == 1 {
					close(started)
					<-release
				} else if fail {
					return failure
				}
				return publish(path, v)
			}
			first := make(chan error, 1)
			go func() { first <- m.Put(ctx, sample("block")) }()
			<-started
			canceled, cancel := context.WithCancel(ctx)
			defer cancel()
			withdrawn := make(chan error, 1)
			go func() { withdrawn <- m.Put(canceled, sample("allowlist")) }()
			eventually(t, func() bool { return len(m.file.queue) == 1 })
			cancel()
			if err := <-withdrawn; !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}
			results := make(chan error, 32)
			exp := time.Now().Add(time.Minute)
			for i := range cap(results) {
				go func() {
					ok, err := m.Consume(ctx, "tenant", strconv.Itoa(i), exp)
					if ok != (err == nil) {
						t.Error("inconsistent acknowledgment")
					}
					results <- err
				}()
			}
			eventually(t, func() bool { return len(m.file.queue) == 33 })
			closed := make(chan error, 1)
			if !fail {
				go func() { closed <- m.Close() }()
				eventually(t, func() bool {
					m.file.gate.RLock()
					defer m.file.gate.RUnlock()
					return m.file.closing
				})
				if second, err := OpenFile(dir, 64); err == nil {
					second.Close()
					t.Fatal("released lock before draining")
				}
			}
			unblock()
			if err := <-first; err != nil {
				t.Fatal(err)
			}
			for range cap(results) {
				if err := <-results; fail && !errors.Is(err, failure) || !fail && err != nil {
					t.Fatal("bad batch result", err)
				}
			}
			if fail {
				if _, err := m.Reserve(ctx, reservation()); !errors.Is(err, failure) {
					t.Fatal("failure not sticky", err)
				}
				if err := m.Close(); !errors.Is(err, failure) {
					t.Fatal(err)
				}
			} else if err := <-closed; err != nil {
				t.Fatal(err)
			}
			if err := m.Put(ctx, sample("block")); !errors.Is(err, ErrClosed) {
				t.Fatal(err)
			}
			reopened, err := OpenFile(dir, 64)
			if err != nil {
				t.Fatal(err)
			}
			defer reopened.Close()
			if len(reopened.restrictions) != 1 || len(reopened.nonces) != map[bool]int{true: 0, false: 32}[fail] {
				t.Fatal("lost accepted writes or committed a canceled/failed batch")
			}
		})
	}
}

func TestLegacyPendingSnapshot(t *testing.T) {
	dir := t.TempDir()
	q := reservation()
	a, b := q.lease(), q.lease()
	b.WindowID = a.WindowID
	// Version 1, before the Settled field. Seven delivered and two pending.
	raw := fmt.Sprintf(`{"Version":1,"Nonces":{},"Restrictions":[],"Budgets":{%q:{
		"Used":17,"Inflight":2,"ExpiresAt":%q,"WindowID":%q,"Window":%d,"Pending":{%q:5,%q:5}
	}}}`, a.Key, time.Now().Add(q.Window).UTC().Format(time.RFC3339Nano), a.WindowID, q.Window, a.ID, b.ID)
	if err := os.WriteFile(filepath.Join(dir, "state.json"), []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	for _, lease := range []BudgetLease{a, b} {
		db, err := OpenFile(dir, 16)
		if err != nil {
			t.Fatal(err)
		}
		actual := int64(0)
		if lease == a {
			actual = 3
		}
		got, err := (BudgetLedger{db}).Settle(t.Context(), lease, actual)
		if closeErr := db.Close(); closeErr != nil {
			t.Fatal(closeErr)
		}
		if err != nil || got != 10 {
			t.Fatalf("settled=%d, err=%v", got, err)
		}
	}
}

func TestLegacyPendingFloor(t *testing.T) {
	b := budget{Used: 3, Inflight: 2, WindowID: "prior", Window: time.Minute, ExpiresAt: time.Now().Add(time.Minute), Pending: map[string]int64{"a": 2, "b": 3}}
	if !b.restore() || b.Settled != 0 || b.Used != 5 {
		t.Fatal("pending usage was lost on restore", b)
	}
	b.Pending["a"] = math.MaxInt64
	if b.restore() {
		t.Fatal("accepted overflowing pending costs")
	}
}

func TestSettledExcludesPending(t *testing.T) {
	file, err := OpenFile(t.TempDir(), 16)
	if err != nil {
		t.Fatal(err)
	}
	for name, db := range map[string]BudgetStore{"memory": NewMemory(8), "file": file, "redis": startRedis(t).client(t)} {
		t.Run(name, func(t *testing.T) {
			defer db.Close()
			q := reservation()
			q.Cost, q.Limit = 250, 500
			a, err := db.Reserve(t.Context(), q)
			if err != nil || !a.Allowed || a.Used != 250 {
				t.Fatal(a, err)
			}
			b, err := db.Reserve(t.Context(), q)
			if err != nil || !b.Allowed || b.Used != 500 {
				t.Fatal(b, err)
			}
			ledger := BudgetLedger{db}
			for _, actual := range []int64{250, 99} {
				if n, err := ledger.Settle(t.Context(), a.Lease, actual); err != nil || n != 250 {
					t.Fatal(n, err)
				}
			}
			if g, err := db.Reserve(t.Context(), q); err != nil || g.Allowed || g.Used != 500 || g.Inflight != 1 {
				t.Fatal(g, err)
			}
			if n, err := ledger.Settle(t.Context(), b.Lease, 0); err != nil || n != 250 {
				t.Fatal(n, err)
			}
			if g, err := db.Reserve(t.Context(), q); err != nil || !g.Allowed || g.Used != 500 || g.Inflight != 1 {
				t.Fatal(g, err)
			}
		})
	}
}
