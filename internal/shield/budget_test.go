package shield

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/evidence"
	"github.com/0xauditx/trailglass/internal/live"
	"github.com/0xauditx/trailglass/internal/rules"
	"github.com/0xauditx/trailglass/internal/store"
	embedded "github.com/0xauditx/trailglass/rules"
)

type budgetTransport func(*http.Request) (*http.Response, error)

func (fn budgetTransport) RoundTrip(r *http.Request) (*http.Response, error) { return fn(r) }

func originalBudgetRules(t *testing.T) *rules.Snapshot {
	t.Helper()
	raw, err := embedded.Builtin.ReadFile("behaviors.json")
	if err != nil {
		t.Fatal(err)
	}
	original := strings.NewReplacer(
		`"blocked_tools": []`, `"blocked_tools": ["original_deny"]`,
		`"challenge_records": 250`, `"challenge_records": 2`,
		`"block_records": 500`, `"block_records": 3`,
		`"email"`, `"original_field"`,
		`"window": "60s"`, `"window": "90s"`,
	).Replace(string(raw))
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "behaviors.json"), []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	old, err := rules.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	return old
}

func TestBudgetResponsePinnedAcrossReload(t *testing.T) {
	old := originalBudgetRules(t)
	next, err := rules.Load("")
	if err != nil {
		t.Fatal(err)
	}
	db := store.NewMemory(16)
	defer db.Close()
	c, err := live.New(live.Options{Rules: old, Mode: enforce.ModeEnforce, Budgets: db, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	p, err := New("http://example.invalid", Config{Rules: old, Tenant: "t", SessionCookie: "sid"}, c)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	started, release := make(chan struct{}), make(chan struct{})
	const body = `[{"original_field":1},{},{}]`
	p.proxy.Transport = budgetTransport(func(r *http.Request) (*http.Response, error) {
		close(started)
		select {
		case <-release:
		case <-r.Context().Done():
			return nil, r.Context().Err()
		case <-time.After(3 * time.Second):
			return nil, errors.New("reload timed out")
		}
		return &http.Response{Request: r, StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body)), ContentLength: int64(len(body))}, nil
	})
	r := httptest.NewRequest("GET", "/api/export", nil)
	r.AddCookie(&http.Cookie{Name: "sid", Value: "reader"})
	facts := p.edge.Facts(r)
	w := httptest.NewRecorder()
	done := make(chan struct{})
	go func() { defer close(done); p.ServeHTTP(w, r) }()
	select {
	case <-started:
	case <-done:
		t.Fatal("request terminated before forwarding", w.Code)
	case <-time.After(3 * time.Second):
		t.Fatal("request did not reach transport")
	}
	ok := p.SetRules(next) && c.SetRules(next)
	close(release)
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("proxy never finished")
	}
	if !ok || w.Code != 200 || w.Body.String() != body {
		t.Fatal("reload or forwarding failed", w.Code)
	}
	s := c.Snapshot()
	if s.RulesHash != next.Hash() || s.Counters["d10_sensitive_key_hits"] != 1 || s.Counters["d10_records_inspected"] != 3 ||
		s.Counters["store_errors"] != 0 || len(s.ActiveBlocks) != 1 || s.ActiveBlocks[0].Reason != enforce.ExfilBlock {
		t.Fatal("response did not use original keys and threshold", s.Counters, s.ActiveBlocks)
	}
	q := store.BudgetReservation{Tenant: facts.Tenant, ScopeKey: facts.ScopeKey(), RouteKey: evidence.ID(facts.RouteTemplate), Window: 90 * time.Second, Limit: 4, Cost: 1, MaxInflight: 1}
	if g, err := db.Reserve(t.Context(), q); err != nil || !g.Allowed || g.Used != 4 || g.Inflight != 1 {
		t.Fatal("original reservation not settled", g, err)
	}
	q.Window = time.Minute
	if g, err := db.Reserve(t.Context(), q); err != nil || !g.Allowed || g.Used != 1 || g.Inflight != 1 {
		t.Fatal("new window charged for old response", g, err)
	}
}

func TestOverflowDuringSplitRulePublication(t *testing.T) {
	// The edge has published its new rules, the coordinator has not yet.
	c, err := live.New(live.Options{Mode: enforce.ModeEnforce, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	e, err := NewEdge(Config{Tenant: "t", SessionCookie: "sid"}, c)
	if err != nil {
		t.Fatal(err)
	}
	if !e.SetRules(originalBudgetRules(t)) {
		t.Fatal("edge reload failed")
	}
	const call = `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"%s"}}`
	var calls []string
	for i := range 16 {
		calls = append(calls, fmt.Sprintf(call, fmt.Sprintf("read_%d", i)))
	}
	calls = append(calls, fmt.Sprintf(call, "original_deny"))
	body := "[" + strings.Join(calls, ",") + "]"
	req := httptest.NewRequest("POST", "/mcp", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: "sid", Value: "reader"})
	defer func() { req.Body.Close() }()
	w := httptest.NewRecorder()
	f, allowed := e.Authorize(w, req, 429, false)
	if allowed || !f.MCPOverflowBlocked || w.Code != 403 {
		t.Fatal("overflow did not use edge snapshot", w.Code)
	}
	got, err := io.ReadAll(req.Body)
	if err != nil || string(got) != body {
		t.Fatal("request body changed", err)
	}
}

func TestBudgetUpstreamFailureReleasesSlot(t *testing.T) {
	db := store.NewMemory(16)
	defer db.Close()
	c, err := live.New(live.Options{Mode: enforce.ModeEnforce, Budgets: db, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	p, err := New("http://example.invalid", Config{Tenant: "t", SessionCookie: "sid"}, c)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	p.proxy.Transport = budgetTransport(func(*http.Request) (*http.Response, error) { return nil, errors.New("upstream unavailable") })
	for range 10 {
		req := httptest.NewRequest("GET", "/api/export?limit=100", nil)
		req.AddCookie(&http.Cookie{Name: "sid", Value: "reader"})
		w := httptest.NewRecorder()
		p.ServeHTTP(w, req)
		if w.Code != 502 {
			t.Fatal("unrefunded upstream failure", w.Code)
		}
	}
	if c.Snapshot().Counters["d10_settlement_errors"] != 0 {
		t.Fatal("settlement failed")
	}
}
