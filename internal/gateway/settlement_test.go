package gateway

import (
	"context"
	"fmt"
	"io"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/live"
	"github.com/0xauditx/trailglass/internal/shield"
	"github.com/0xauditx/trailglass/internal/state"
	"github.com/0xauditx/trailglass/internal/store"
)

type countedLedger struct {
	*store.Memory
	reserves, settles atomic.Int64
	first             func(context.Context, store.BudgetLease, int64) (store.Settlement, error)
}

func (db *countedLedger) Reserve(ctx context.Context, q store.BudgetReservation) (store.BudgetGrant, error) {
	db.reserves.Add(1)
	return db.Memory.Reserve(ctx, q)
}

func (db *countedLedger) SettleBudget(ctx context.Context, l store.BudgetLease, n int64) (store.Settlement, error) {
	if db.settles.Add(1) == 1 && db.first != nil {
		return db.first(ctx, l, n)
	}
	return db.Memory.SettleBudget(ctx, l, n)
}

func settlementGate(t *testing.T, only, auth bool) (*Server, *countedLedger) {
	t.Helper()
	db := &countedLedger{Memory: store.NewMemory(32)}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	})
	c, err := live.New(live.Options{RequestOnly: only, Mode: enforce.ModeEnforce, Budgets: db, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	var token []byte
	if auth {
		token = []byte("test-only")
	}
	s, err := New("", "envoy", token, shield.Config{Tenant: "local", TrustedProxies: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}, SessionHeader: "X-Session-Ref"}, c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s, db
}

func callback(s *Server, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", "/v1/observe", strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer test-only")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}

func report(id string, n int) string {
	return fmt.Sprintf(`{"session_ref":"example","request_id":%q,"status":200,"record_count":%d}`, id, n)
}

func TestRequestOnly(t *testing.T) {
	for _, auth := range []bool{false, true} {
		s, db := settlementGate(t, true, auth)
		for range 100 {
			authorizeID(t, s, "/api/items")
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, request("/v1/authorize", "/api/items?limit=501"))
		if w.Code != 403 || w.Header().Get("X-Trailglass-Action") != "block" {
			t.Fatal(w.Code)
		}
		if callback(s, report("unmatched", 50)).Code != 404 {
			t.Fatal("observation enabled")
		}
		m := s.MetricsSnapshot()
		if db.reserves.Load() != 0 || db.settles.Load() != 0 || m.Enabled != 0 || m.Pending != 0 || m.Expected != 0 || m.Observations[disabled] != 1 || s.coord.MetricsSnapshot().Allowed != 100 {
			t.Fatal(m)
		}
	}
}

func TestRequestOnlyPolicy(t *testing.T) {
	s, db := settlementGate(t, true, true)
	for _, tc := range []struct{ path, body string }{
		{"/mcp", "[" + strings.Repeat(`{"jsonrpc":"2.0","id":1,"method":"tools/list"},`, 20) + `{"jsonrpc":"2.0","id":2,"method":"tools/list"}]`},
		{"/graphql", `{"query":"query {` + strings.Repeat(" a: user { name } ", 31) + `}"}`},
	} {
		req := request("/v1/authorize", tc.path)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Session-Ref", tc.path[1:])
		req.Body = io.NopCloser(strings.NewReader(tc.body))
		req.ContentLength = int64(len(tc.body))
		w := httptest.NewRecorder()
		s.ServeHTTP(w, req)
		if w.Code != 403 || db.reserves.Load() != 0 {
			t.Fatal(tc.path, w.Code)
		}
	}
}

func TestTerminalEviction(t *testing.T) {
	s, db := settlementGate(t, false, true)
	id := authorizeID(t, s, "/api/items")
	if callback(s, report(id, 1)).Code != 202 {
		t.Fatal("initial settlement")
	}
	s.pendingMu.Lock()
	until := time.Now().Add(terminalTTL)
	for i := range pendingLimit {
		s.recentTerminal.Put(state.Key{Tenant: s.tenant, ID: strconv.Itoa(i)}, terminal{}, until)
	}
	size := s.recentTerminal.Len()
	s.pendingMu.Unlock()
	if size != pendingLimit || s.MetricsSnapshot().TerminalEvictions != 1 || callback(s, report(id, 1)).Code != 404 || db.settles.Load() != 1 || s.coord.MetricsSnapshot().D10Responses != 1 {
		t.Fatal(size, s.MetricsSnapshot())
	}
}

func TestObservedInflightAndCapacity(t *testing.T) {
	s, db := settlementGate(t, false, true)
	id := authorizeID(t, s, "/api/items")
	for range 7 {
		authorizeID(t, s, "/api/items")
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, request("/v1/authorize", "/api/items"))
	if w.Code != 429 || s.MetricsSnapshot().Pending != 8 {
		t.Fatal(w.Code, s.MetricsSnapshot())
	}
	// Reserve all remaining slots as concurrent, unfinished admissions.
	for range pendingLimit - 8 {
		if !s.acquire() {
			t.Fatal("slot lost after denial")
		}
	}
	w = httptest.NewRecorder()
	s.ServeHTTP(w, request("/v1/authorize", "/api/other"))
	if m := s.MetricsSnapshot(); w.Code != 503 || db.reserves.Load() != 9 || m.CapacityRejections != 1 || m.Expected != 8 {
		t.Fatal(w.Code, m)
	}
	if callback(s, report(id, 1)).Code != 202 {
		t.Fatal("active pending evicted")
	}
	authorizeID(t, s, "/api/items")
	if s.MetricsSnapshot().Pending != 8 {
		t.Fatal(s.MetricsSnapshot())
	}
}

func TestObservedIdempotency(t *testing.T) {
	s, db := settlementGate(t, false, true)
	id := authorizeID(t, s, "/api/items")
	if w := callback(s, report(id, 2)); w.Code != 202 {
		t.Fatal(w.Code)
	}
	retry := fmt.Sprintf(`{"record_count":2,"status":200,"network_ref":"other","request_id":%q,"sensitive_field_density":-0.0}`, id)
	check := func() {
		if w := callback(s, retry); w.Code != 202 {
			t.Error(w.Code)
		}
	}
	for range 100 {
		check()
	}
	var wg sync.WaitGroup
	for range 64 {
		wg.Add(1)
		go func() { defer wg.Done(); check() }()
	}
	wg.Wait()
	if callback(s, report(id, 3)).Code != 409 {
		t.Fatal("conflicting measurements")
	}
	m := s.MetricsSnapshot()
	liveStats := s.coord.MetricsSnapshot()
	if db.settles.Load() != 1 || m.Observations[accepted] != 1 || m.Observations[conflict] != 1 || m.Observations[duplicate] != 164 || m.Pending != 0 || liveStats.D10Responses != 1 || liveStats.D10RecordsInspected != 2 {
		t.Fatal(m, liveStats)
	}
	if n := testing.AllocsPerRun(100, func() { _ = s.MetricsSnapshot() }); n != 0 {
		t.Fatal(n)
	}
}

func TestConcurrentSettlement(t *testing.T) {
	s, db := settlementGate(t, false, true)
	entered, release := make(chan struct{}), make(chan struct{})
	db.first = func(ctx context.Context, l store.BudgetLease, n int64) (store.Settlement, error) {
		close(entered)
		select {
		case <-release:
			return db.Memory.SettleBudget(ctx, l, n)
		case <-ctx.Done():
			return store.Settlement{}, ctx.Err()
		}
	}
	body := report(authorizeID(t, s, "/api/items"), 1)
	done := make(chan int, 1)
	go func() { done <- callback(s, body).Code }()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("settlement did not start")
	}
	w := callback(s, body)
	close(release)
	if got := <-done; got != 202 || w.Code != 503 || w.Header().Get("Retry-After") != "1" || s.MetricsSnapshot().Observations[settling] != 1 || db.settles.Load() != 1 {
		t.Fatal(got, w.Code)
	}
}

func TestSettlementRecovery(t *testing.T) {
	for _, committed := range []bool{false, true} {
		s, db := settlementGate(t, false, true)
		db.first = func(ctx context.Context, l store.BudgetLease, n int64) (store.Settlement, error) {
			if committed {
				if _, err := db.Memory.SettleBudget(ctx, l, n); err != nil {
					t.Error(err)
				}
			}
			return store.Settlement{Outcome: store.SettlementError}, context.DeadlineExceeded
		}
		id := authorizeID(t, s, "/api/items")
		if callback(s, report(id, 7)).Code != 503 || s.coord.MetricsSnapshot().D10Responses != 0 || s.MetricsSnapshot().Pending != 1 {
			t.Fatal("false acceptance")
		}
		if callback(s, report(id, 8)).Code != 409 || callback(s, report(id, 7)).Code != 202 || callback(s, report(id, 7)).Code != 202 {
			t.Fatal("retry")
		}
		m := s.MetricsSnapshot()
		if m.Pending != 0 || m.Observations[settlementError] != 1 || m.Observations[accepted] != 1 || m.Observations[duplicate] != 1 || db.settles.Load() != 2 || s.coord.MetricsSnapshot().D10Responses != 1 {
			t.Fatal(m)
		}
	}
}

func TestCorrelationAndIdleExpiry(t *testing.T) {
	s, db := settlementGate(t, false, true)
	peer, _ := settlementGate(t, false, true)
	id := authorizeID(t, s, "/api/items")
	if callback(peer, report(id, 900)).Code != 404 || callback(s, report("unknown", 900)).Code != 404 {
		t.Fatal("unmatched")
	}
	for _, bad := range []string{`{"session_ref":"example","status":200}`, report("bad id", 1), strings.Replace(report(id, 1), "{", `{"status":200,`, 1), report(id, 1) + "{}", strings.Repeat(" ", 16384) + report(id, 1)} {
		if callback(s, bad).Code != 400 {
			t.Fatal("invalid callback accepted")
		}
	}
	k := state.Key{Tenant: "local", ID: id}
	s.pendingMu.Lock()
	p, _ := s.pending.Peek(k)
	s.pending.Put(k, p, time.Now())
	s.pendingMu.Unlock()
	deadline := time.Now().Add(3 * time.Second)
	for s.MetricsSnapshot().Expired == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if s.MetricsSnapshot().Expired != 1 || callback(s, report(id, 900)).Code != 410 || db.settles.Load() != 0 {
		t.Fatal("sweeper", s.MetricsSnapshot())
	}
	db.first = func(context.Context, store.BudgetLease, int64) (store.Settlement, error) {
		return store.Settlement{Outcome: store.SettlementExpired}, nil
	}
	id = authorizeID(t, s, "/api/items")
	for range 2 {
		if callback(s, report(id, 900)).Code != 410 {
			t.Fatal("expired lease")
		}
	}
	if db.settles.Load() != 1 || s.MetricsSnapshot().Expired != 2 {
		t.Fatal(s.MetricsSnapshot())
	}
	for _, g := range []*Server{s, peer} {
		if g.coord.MetricsSnapshot().D10Responses != 0 || len(g.coord.Snapshot().ActiveBlocks) != 0 {
			t.Fatal("uncorrelated observation")
		}
	}
	s.Close()
}

func TestUnmeteredAndShadowAdmission(t *testing.T) {
	s, db := settlementGate(t, false, true)
	id := authorizeID(t, s, "/public")
	if db.reserves.Load() != 0 || callback(s, report(id, 1)).Code != 202 {
		t.Fatal("unmetered admission")
	}
	s.coord.SetMode(enforce.ModeShadow)
	id = authorizeID(t, s, "/api/items")
	s.coord.SetMode(enforce.ModeEnforce)
	if callback(s, report(id, 900)).Code != 202 || len(s.coord.Snapshot().ActiveBlocks) != 0 || s.coord.MetricsSnapshot().D10Responses != 2 {
		t.Fatal("lost admission mode")
	}
}

func TestObservationCanonicalMeasurements(t *testing.T) {
	s, db := settlementGate(t, false, true)
	id := authorizeID(t, s, "/api/items")
	first := fmt.Sprintf(`{"request_id":%q,"session_ref":"example","status":200,"record_count":2,"bytes_observed":25,"sensitive_key_hits":1,"sensitive_field_density":0.0,"truncated":false,"skipped_reason":"","policy_violation_ref":"policy","trusted_violation":false}`, id)
	reordered := fmt.Sprintf(`{
		"trusted_violation": false, "policy_violation_ref": "policy",
		"skipped_reason": "", "truncated": false,
		"sensitive_field_density": -0.0, "sensitive_key_hits": 1,
		"bytes_observed": 25, "record_count": 2, "status": 200,
		"session_ref": "example", "request_id": %q
	}`, id)
	for _, body := range []string{first, reordered} {
		if w := callback(s, body); w.Code != 202 {
			t.Fatal(w.Code)
		}
	}
	changes := [][2]string{
		{`"status": 200`, `"status": 201`},
		{`"record_count": 2`, `"record_count": 3`},
		{`"bytes_observed": 25`, `"bytes_observed": 26`},
		{`"sensitive_key_hits": 1`, `"sensitive_key_hits": 2`},
		{`-0.0`, `0.5`},
		{`"truncated": false`, `"truncated": true`},
		{`"skipped_reason": ""`, `"skipped_reason": "other"`},
		{`"policy_violation_ref": "policy"`, `"policy_violation_ref": "other"`},
		{`"trusted_violation": false`, `"trusted_violation": true`},
	}
	for _, change := range changes {
		if w := callback(s, strings.Replace(reordered, change[0], change[1], 1)); w.Code != 409 {
			t.Errorf("change %s: got %d", change[0], w.Code)
		}
	}
	m := s.MetricsSnapshot()
	if m.Observations[accepted] != 1 || m.Observations[duplicate] != 1 || m.Observations[conflict] != uint64(len(changes)) || db.settles.Load() != 1 {
		t.Fatal(m)
	}
}
