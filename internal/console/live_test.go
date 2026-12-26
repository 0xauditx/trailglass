package console

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/live"
	"github.com/0xauditx/trailglass/internal/remediate"
)

type operations struct{ canceled enforce.Target }

func (o *operations) CancelAndRevoke(tenant string, scope enforce.Scope, ref string) {
	o.canceled = enforce.Target{Tenant: tenant, Scope: scope, Ref: ref}
}
func (*operations) Dropped() uint64 { return 3 }
func (*operations) Receipts() []remediate.Receipt {
	return []remediate.Receipt{{TenantRef: "local", State: "revoked", ItemID: "private_id"}, {TenantRef: "another"}}
}

const localHost = "127.0.0.1:8787"
const testOperator = "test-only-operator"

func newRoom(t *testing.T, demo bool) (*LiveServer, *operations) {
	t.Helper()
	c, err := live.New(live.Options{Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	o := new(operations)
	opts := LiveOptions{Tenant: "local", Token: []byte(testOperator), Demo: demo, Remediation: o, KnownBenignDisrupted: func() uint64 { return 0 }}
	if demo {
		opts.Token = nil
	}
	if _, err := NewLive("0.0.0.0:8787", c, opts); err == nil {
		t.Fatal("non-loopback")
	}
	s, err := NewLive("", c, opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s, o
}

func localRequest(method, path, body string) *http.Request {
	r := httptest.NewRequest(method, "http://"+localHost+path, strings.NewReader(body))
	r.RemoteAddr = "127.0.0.1:1024"
	r.Header.Set("Origin", "http://"+localHost)
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	r.Header.Set("X-Trailglass-Operator", testOperator)
	return r
}
func issue(s *LiveServer, r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	s.HTTP.Handler.ServeHTTP(w, r)
	return w
}

func TestLiveConsole(t *testing.T) {
	s, _ := newRoom(t, false)
	page := issue(s, localRequest("GET", "/", ""))
	csp := page.Header().Get("Content-Security-Policy")
	if page.Code != 200 || !strings.Contains(csp, "script-src 'nonce-") || strings.Contains(csp, "unsafe-inline") || !strings.Contains(page.Body.String(), "createElementNS") {
		t.Fatal("invalid page or CSP")
	}
	for _, unsafe := range []string{"innerHTML", "__NONCE__", testOperator, "<script src="} {
		if strings.Contains(page.Body.String(), unsafe) {
			t.Fatal("unsafe live page")
		}
	}
	if issue(s, localRequest("GET", "/api/demo/session", "")).Code != 404 {
		t.Fatal("live operator token disclosed")
	}
	r := localRequest("GET", "/", "")
	r.Host = "example.invalid:8787"
	if issue(s, r).Code != 403 {
		t.Fatal("untrusted host")
	}
	r = localRequest("GET", "/healthz", "")
	r.RemoteAddr = "192.0.2.1:1234"
	if issue(s, r).Code != 403 {
		t.Fatal("untrusted peer")
	}
	for _, path := range []string{"/api/live/snapshot", "/v1/snapshot"} {
		w := issue(s, localRequest("GET", path, ""))
		var v liveView
		if json.Unmarshal(w.Body.Bytes(), &v) != nil || v.Revision != 1 || v.KnownBenignDisrupted != nil || v.Mode != "shadow" || len(v.Receipts) != 1 || v.Receipts[0].ItemID != "" {
			t.Fatal(path)
		}
	}
	for _, name := range []string{"blocked", "challenged", "decoy_isolated", "degraded", "remediation_drops"} {
		if !strings.Contains(issue(s, localRequest("GET", "/metrics", "")).Body.String(), "trailglass_live_"+name+"_total") {
			t.Fatal(name)
		}
	}
}

func TestLiveDemoSession(t *testing.T) {
	s, _ := newRoom(t, true)
	r := localRequest("GET", "/api/demo/session", "")
	r.Header.Del("Origin")
	w := issue(s, r)
	var result struct{ Token string }
	if json.Unmarshal(w.Body.Bytes(), &result) != nil || len(result.Token) < 32 {
		t.Fatal("missing generated demo token")
	}
	r.Header.Set("Sec-Fetch-Site", "cross-site")
	if issue(s, r).Code != 403 {
		t.Fatal("cross-origin disclosure")
	}
	request := localRequest("POST", "/api/operator/mode", `{"mode":"enforce","revision":1}`)
	request.Header.Set("X-Trailglass-Operator", result.Token)
	if issue(s, request).Code != 200 {
		t.Fatal("demo session")
	}
	v := s.view()
	if !v.Demo || v.KnownBenignDisrupted == nil || v.Mode != "enforce" {
		t.Fatal("labeled demo missing")
	}
}

func TestOperator(t *testing.T) {
	s, o := newRoom(t, false)
	ctx := context.Background()
	const payload = `{"revision":1,"mode":"enforce"}`
	const change = "/api/operator/mode"
	for _, bad := range []struct {
		name, value string
		status      int
	}{
		{"Origin", "http://127.0.0.1:8788", 403}, {"Sec-Fetch-Site", "cross-site", 403},
		{"Origin", "", 403}, {"X-Trailglass-Operator", "", 401},
	} {
		r := localRequest("POST", change, payload)
		r.Header.Set(bad.name, bad.value)
		if issue(s, r).Code != bad.status {
			t.Fatal(bad.name)
		}
	}
	for _, body := range []string{payload + payload, `{"revision":1,"mode":"invalid"}`, `{"revision":1,"mode":"shadow","tenant_ref":"other"}`, `{"revision":1,"mode":"enforce","unknown":true}`} {
		if issue(s, localRequest("POST", change, body)).Code != 400 {
			t.Fatal("bad mode accepted")
		}
	}
	var wg sync.WaitGroup
	statuses := make(chan int, 2)
	for range 2 {
		wg.Add(1)
		go func() { defer wg.Done(); statuses <- issue(s, localRequest("POST", change, payload)).Code }()
	}
	wg.Wait()
	a, b := <-statuses, <-statuses
	if !(a == 200 && b == 409 || b == 200 && a == 409) {
		t.Fatal(a, b)
	}
	f := live.RequestFacts{Tenant: "local", SessionRef: "client"}
	const blocks = "/api/operator/blocks"
	const add = `{"revision":2,"scope":"session","target_ref":"client","ttl_seconds":%d,"reason":"review"}`
	for _, ttl := range []int{0, -1, 86401} {
		if issue(s, localRequest("POST", blocks, fmt.Sprintf(add, ttl))).Code != 400 {
			t.Fatal("unsafe TTL")
		}
	}
	if issue(s, localRequest("POST", blocks, fmt.Sprintf(add, 300))).Code != 200 || s.coord.Decide(ctx, f).Action != enforce.ActionBlock {
		t.Fatal("block not enforced")
	}
	if issue(s, localRequest("DELETE", blocks, `{"revision":3,"scope":"session","target_ref":"client"}`)).Code != 200 || s.coord.Decide(ctx, f).Action != enforce.ActionAllow || o.canceled != (enforce.Target{Tenant: "local", Scope: enforce.Session, Ref: "client"}) {
		t.Fatal("unblock failed")
	}
	if issue(s, localRequest("POST", "/api/operator/allowlist", `{"revision":4,"scope":"session","target_ref":"client","ttl_seconds":900}`)).Code != 200 {
		t.Fatal("allowlist")
	}
	f.RouteTemplate = "/objects/{id}"
	f.IsChallengeEligible = true
	for i := range 20 {
		f.ObjectID = fmt.Sprint(i)
		if s.coord.Decide(ctx, f).Action != enforce.ActionAllow {
			t.Fatal("allowlist ineffective")
		}
	}
	v := s.view()
	if v.Revision != 5 || len(v.Audit) != 4 || v.Audit[1].Reason != "review" || v.Audit[2].Action != "unblock" {
		t.Fatal("audit history")
	}
	v.Audit[0].Mode = "shadow"
	if s.view().Audit[0].Mode != "enforce" {
		t.Fatal("mutable history")
	}
}

func TestLiveStream(t *testing.T) {
	s, _ := newRoom(t, false)
	r := localRequest("GET", "/api/live/events", "")
	ctx, cancel := context.WithCancel(r.Context())
	cancel()
	w := &streamRecorder{ResponseRecorder: httptest.NewRecorder()}
	s.HTTP.Handler.ServeHTTP(w, r.WithContext(ctx))
	if w.Body.String() != "data: refresh\n\n" || len(w.deadlines) != 2 || !w.deadlines[1].IsZero() {
		t.Fatal("stream deadline")
	}
	for range 32 {
		if s.hub.subscribe() == nil {
			t.Fatal("early stream rejection")
		}
	}
	if issue(s, r).Code != 503 {
		t.Fatal("stream limit")
	}
	s.Close()
	if issue(s, r).Code != 503 {
		t.Fatal("subscription after close")
	}
}
