package integration_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/fingerprint"
	"github.com/0xauditx/trailglass/internal/gateway"
	"github.com/0xauditx/trailglass/internal/live"
	"github.com/0xauditx/trailglass/internal/remediate"
	"github.com/0xauditx/trailglass/internal/rules"
	"github.com/0xauditx/trailglass/internal/shield"
	"github.com/0xauditx/trailglass/internal/store"
	embedded "github.com/0xauditx/trailglass/rules"
)

func waveCoordinator(t *testing.T, o live.Options) *live.Coordinator {
	t.Helper()
	o.Timeout = time.Second
	c, err := live.New(o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return c
}

func waveProxy(t *testing.T, c *live.Coordinator, cfg shield.Config, origin http.HandlerFunc) (*httptest.Server, *shield.Proxy) {
	t.Helper()
	cfg.Tenant = "local"
	cfg.SessionCookie = "sid"
	p, err := shield.New(server(t, origin).URL, cfg, c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	s := httptest.NewUnstartedServer(p)
	s.Config = shield.Server("", p)
	s.TLS = s.Config.TLSConfig
	s.EnableHTTP2 = true
	s.StartTLS()
	s.Client().Timeout = 4 * time.Second
	t.Cleanup(s.Close)
	return s, p
}

func exchange(s *httptest.Server, method, path, body string, headers map[string]string) (int, []byte, error) {
	req, err := http.NewRequest(method, s.URL+path, strings.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := s.Client().Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	return resp.StatusCode, data, err
}

func expectHTTP(t *testing.T, s *httptest.Server, method, path, body string, headers map[string]string, status int) []byte {
	t.Helper()
	got, data, err := exchange(s, method, path, body, headers)
	if err != nil || got != status {
		t.Fatalf("%s %s: got %d want %d, err %v", method, path, got, status, err)
	}
	return data
}

func TestV2PathSweep(t *testing.T) {
	c := coordinator(t)
	s, _ := waveProxy(t, c, shield.Config{}, func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "throttle") {
			w.WriteHeader(429)
			return
		}
		w.WriteHeader(404)
	})
	for i := 1; i <= 45; i++ {
		want := 404
		if i >= 25 {
			want = 429
		}
		if i >= 40 {
			want = 403
		}
		expectHTTP(t, s, "GET", "/api/v2/p"+strconv.Itoa(i), "", map[string]string{"Cookie": "sid=one"}, want)
		expectHTTP(t, s, "GET", "/api/v2/throttle"+strconv.Itoa(i), "", map[string]string{"Cookie": "sid=two"}, 429)
	}
	snap := c.Snapshot()
	if snap.Blocked != 6 || snap.Challenged != 15 || len(snap.ActiveBlocks) != 1 || snap.ActiveBlocks[0].Reason != enforce.PathSweepBlock || len(snap.Findings) == 0 || snap.Findings[0].Detector != "D08" {
		t.Fatal("D08 accounting or 429 amplification", snap.Blocked, snap.Challenged)
	}
}

func TestV2ToolFamilies(t *testing.T) {
	for _, tc := range []struct {
		name      string
		uas       []string
		challenge bool
	}{
		{"tools", []string{"Go-http-client/1.1", "curl/8.0", "nuclei/3"}, true},
		{"office", []string{"Chrome/130", "Firefox/130", "Safari/17"}, false},
		{"mixed", []string{"Chrome/130", "nuclei/3"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := coordinator(t)
			s, _ := waveProxy(t, c, shield.Config{}, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
			for i, ua := range tc.uas {
				status := 200
				if tc.challenge && i == len(tc.uas)-1 {
					status = 429
				}
				expectHTTP(t, s, "GET", "/health", "", map[string]string{"User-Agent": ua, "Accept-Language": "en", "Sec-Fetch-Site": "same-origin"}, status)
			}
			snap := c.Snapshot()
			if snap.Blocked != 0 || (snap.Challenged > 0) != tc.challenge || tc.challenge && snap.RecentDecisions[len(tc.uas)-1].DetectorID != "D09" {
				t.Fatal("incorrect network policy")
			}
		})
	}
}

func TestV2ProxyContradiction(t *testing.T) {
	c := coordinator(t)
	// Supply the known TLS fixture directly to the classifier. No client
	// header is allowed to override the real connection's fingerprint.
	const sample = "t13d1516h2_8daaf6152771_ab7e3b40a677"
	const ua = "Mozilla/5.0 Chrome/131"
	r := httptest.NewRequest("GET", "https://example.test/", nil)
	r.Header.Set("User-Agent", ua)
	r.Header.Set("Accept-Language", "en")
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	sig := fingerprint.MatchSignals(sample, ua, r, c.Rules().Profiles())
	if !sig.ProxyMITMSuspected || !sig.StackMismatch {
		t.Fatal("missing known proxy contradiction")
	}
	d := c.Decide(t.Context(), live.RequestFacts{Tenant: "local", SessionRef: "browser", JA4: sample, ProxyMITMSuspected: sig.ProxyMITMSuspected})
	if d.DetectorID != "D07" || d.Action != enforce.ActionAllow {
		t.Fatal(d)
	}
	// Bind a profile to the loopback TLS client's actual JA4_c and verify
	// that Edge.Facts merges both flags on a live TLS connection.
	e, err := shield.NewEdge(shield.Config{Tenant: "local"}, c)
	if err != nil {
		t.Fatal(err)
	}
	facts := make(chan live.RequestFacts, 2)
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { facts <- e.Facts(r) })
	s := httptest.NewUnstartedServer(h)
	s.Config = shield.Server("", h)
	s.TLS = s.Config.TLSConfig
	s.StartTLS()
	defer s.Close()
	s.Client().Timeout = 4 * time.Second
	for i := range 2 {
		expectHTTP(t, s, "GET", "/", "", map[string]string{"User-Agent": ua, "Accept-Language": "en", "Sec-Fetch-Site": "same-origin"}, 200)
		f := <-facts
		if i == 0 {
			suffix := fingerprint.ParseJA4(f.JA4).C
			if suffix == "" {
				t.Fatal("missing TLS fingerprint")
			}
			next := overridePack(t, "fingerprints.json", "ab7e3b40a677", suffix)
			if !e.SetRules(next) {
				t.Fatal("profile reload")
			}
		} else if !f.ProxyMITMSuspected || !f.HeaderMismatch || len(f.MatchedProfiles) == 0 {
			t.Fatal("edge lost proxy signals")
		}
	}
}

func TestV2ResponseCircuit(t *testing.T) {
	for _, compressed := range []bool{false, true} {
		t.Run(fmt.Sprintf("gzip=%t", compressed), func(t *testing.T) {
			db := store.NewMemory(128)
			defer db.Close()
			blocks := make(chan live.Decision, 4)
			c := waveCoordinator(t, live.Options{Mode: enforce.ModeEnforce, Budgets: db, NetworkRemediation: true, OnAction: func(d live.Decision) {
				if d.Action == enforce.ActionBlock {
					blocks <- d
				}
			}})
			s, _ := waveProxy(t, c, shield.Config{}, func(w http.ResponseWriter, r *http.Request) {
				n := 240
				if r.URL.Query().Get("page") == "2" {
					n = 260
				}
				w.Header().Set("Content-Type", "application/json")
				var dst io.Writer = w
				if compressed {
					w.Header().Set("Content-Encoding", "gzip")
					gz := gzip.NewWriter(w)
					defer gz.Close()
					dst = gz
				}
				fmt.Fprintf(dst, `{"customers":[%s]}`, strings.TrimSuffix(strings.Repeat(`{"email":"synthetic"},`, n), ","))
			})
			headers := map[string]string{"Cookie": "sid=reader", "User-Agent": "Chrome/131", "Accept-Language": "en", "Sec-Fetch-Site": "same-origin"}
			for _, page := range []string{"1", "2"} {
				body := expectHTTP(t, s, "GET", "/api/v2/customers?page="+page, "", headers, 200)
				if !json.Valid(body) {
					t.Fatal("forwarded JSON corrupted")
				}
			}
			select {
			case d := <-blocks:
				if d.Scope != enforce.Session || d.DetectorID != "D10" || d.ReasonCodes[0] != enforce.ExfilBlock || d.ExpiresAt.IsZero() {
					t.Fatal("incorrect response action")
				}
			case <-time.After(2 * time.Second):
				t.Fatal("no response action before next request")
			}
			snap := c.Snapshot()
			if snap.Blocked != 0 || snap.Allowed != 2 || len(snap.ActiveBlocks) != 1 || len(snap.RecentDecisions) != 3 || snap.RecentDecisions[2].DetectorID != "D10" {
				t.Fatal("response incorrectly counted as HTTP block")
			}
			expectHTTP(t, s, "GET", "/health", "", headers, 403)
			expectHTTP(t, s, "GET", "/health", "", map[string]string{"Cookie": "sid=peer"}, 200)
			if len(blocks) != 1 {
				t.Fatal("session was escalated to the network")
			}
		})
	}
}

func TestV2GraphQL(t *testing.T) {
	c := coordinator(t)
	const original = `{ "query": "query { customers { id } }", "variables": {"name":"__schema"} }`
	var hits atomic.Int32
	s, _ := waveProxy(t, c, shield.Config{GraphQLPaths: []string{"/query"}}, func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		if err != nil || string(b) != original {
			t.Error("POST changed")
		}
		hits.Add(1)
	})
	h := map[string]string{"Content-Type": "application/json", "Cookie": "sid=graphql"}
	expectHTTP(t, s, "POST", "/query", original, h, 200)
	expectHTTP(t, s, "POST", "/graphql", `{"query":"{__schema { types { name } }}"}`, h, 429)
	for _, n := range []int{16, 31} {
		var q strings.Builder
		for i := range n {
			fmt.Fprintf(&q, "a%d:customer(id:1){name} ", i)
		}
		code := 429
		if n == 31 {
			code = 403
		}
		expectHTTP(t, s, "POST", "/query", `{"query":"{`+q.String()+`}"}`, h, code)
	}
	snap := c.Snapshot()
	if hits.Load() != 1 || len(snap.ActiveBlocks) != 1 || snap.ActiveBlocks[0].Reason != enforce.GraphQLBlock {
		t.Fatal("GraphQL policy")
	}
}

func TestV2WriteIsolation(t *testing.T) {
	keys := store.EphemeralKeys()
	cfg := shield.Config{Tenant: "local", Keys: &keys, EnableSimulatedWrites: true, TrustedProxies: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}}
	var hits atomic.Int32
	origin := func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }
	shadow := waveCoordinator(t, live.Options{Mode: enforce.ModeShadow})
	s, _ := waveProxy(t, shadow, cfg, origin)
	const path = "/api/v1/internal/tokens"
	var first, second map[string]string
	for _, v := range []*map[string]string{&first, &second} {
		body := expectHTTP(t, s, "POST", path, "private body", nil, 201)
		if json.Unmarshal(body, v) != nil || (*v)["id"] == "" || !strings.HasPrefix((*v)["api_key"], "tg_hk_") || bytes.Contains(body, []byte("private body")) {
			t.Fatal("invalid synthetic response")
		}
	}
	if first["api_key"] == second["api_key"] || first["id"] == second["id"] {
		t.Fatal("reused decoy")
	}
	requestOnly := waveCoordinator(t, live.Options{Mode: enforce.ModeShadow, RequestOnly: true})
	g, err := gateway.New("", "envoy", nil, cfg, requestOnly)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.Close)
	expectHTTP(t, server(t, g), "POST", "/v1/authorize/envoy"+path, "", nil, 403)
	rotated := store.EphemeralKeys()
	rotated.HoneyRefKey = keys.HoneyRefKey
	rotated.PreviousHoneySignKeys = map[string][]byte{keys.ActiveKeyID: keys.HoneySignKey}
	cfg.Keys = &rotated
	peer, _ := waveProxy(t, coordinator(t), cfg, origin)
	expectHTTP(t, peer, "GET", "/api/profile", "", map[string]string{"X-API-Key": first["api_key"]}, 403)
	if hits.Load() != 0 || shadow.Snapshot().DecoyIsolated != 2 || requestOnly.Snapshot().DecoyIsolated != 1 {
		t.Fatal("registered write or replay reached upstream")
	}
}

func overridePack(t *testing.T, name, from, to string) *rules.Snapshot {
	t.Helper()
	dir := t.TempDir()
	b, err := embedded.Builtin.ReadFile(name)
	if err != nil || !bytes.Contains(b, []byte(from)) {
		t.Fatal("missing builtin rule fixture")
	}
	if err = os.WriteFile(filepath.Join(dir, name), bytes.Replace(b, []byte(from), []byte(to), 1), 0600); err != nil {
		t.Fatal(err)
	}
	s, err := rules.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestV2StateRestartAndSync(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "keys.json")
	keys, err := store.LoadOrCreateKeys(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	db, err := store.OpenFile(dir, 256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	replica := func() *store.SyncedBlocks {
		s, err := store.NewSyncedBlocks(t.Context(), db, 5*time.Millisecond)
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
	a, b := replica(), replica()
	client := func(s *store.SyncedBlocks) *live.Coordinator {
		return waveCoordinator(t, live.Options{Mode: enforce.ModeEnforce, SyncedBlocks: s, StoreBackend: "file"})
	}
	ca, cb := client(a), client(b)
	k := enforce.Target{Tenant: "local", Scope: enforce.Session, Ref: "restricted"}
	if !ca.AddBlock(k, time.Minute) {
		t.Fatal("block admission")
	}
	for deadline := time.Now().Add(time.Second); !b.IsBlocked(k) && time.Now().Before(deadline); {
		time.Sleep(time.Millisecond)
	}
	if cb.Decide(t.Context(), live.RequestFacts{Tenant: k.Tenant, SessionRef: k.Ref}).Action != enforce.ActionBlock {
		t.Fatal("cross-replica visibility")
	}
	proof, err := enforce.NewPoWWithStore(keys.PoWKey, nil, 12, db)
	if err != nil {
		t.Fatal(err)
	}
	token := proof.Issue("local", "scope")
	var answer string
	for i := range 1 << 20 {
		candidate := strconv.Itoa(i)
		digest := sha256.Sum256([]byte(token + "." + candidate))
		if binary.BigEndian.Uint16(digest[:])>>4 == 0 {
			answer = candidate
			break
		}
	}
	form := url.Values{"token": {token}, "solution": {answer}}
	req := httptest.NewRequest("POST", "https://example.test"+enforce.VerifyPath, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	if !proof.Solve(rec, req, "local", "scope", false) {
		t.Fatal("could not issue pass")
	}
	req.AddCookie(rec.Result().Cookies()[0])
	ca.Close()
	cb.Close()
	if a.Close() != nil || b.Close() != nil || db.Close() != nil {
		t.Fatal("state close")
	}
	db, err = store.OpenFile(dir, 256)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := store.LoadOrCreateKeys(keyPath)
	if err != nil || !bytes.Equal(loaded.HoneySignKey, keys.HoneySignKey) || !bytes.Equal(loaded.NetworkKey, keys.NetworkKey) {
		t.Fatal("keys lost")
	}
	c := client(replica())
	if c.Decide(t.Context(), live.RequestFacts{Tenant: k.Tenant, SessionRef: k.Ref}).Action != enforce.ActionBlock || c.Snapshot().StoreBackend != "file" {
		t.Fatal("block lost")
	}
	p, err := enforce.NewPoWWithStore(loaded.PoWKey, nil, 12, db)
	if err != nil || !p.Passed(req, "local", "scope", false) || p.Verify("local", "scope", token, answer) {
		t.Fatal("pass lost or nonce replayed")
	}
	rotated, err := enforce.NewPoWWithStore(store.EphemeralKeys().PoWKey, [][]byte{loaded.PoWKey}, 12, db)
	if err != nil || !rotated.Passed(req, "local", "scope", false) {
		t.Fatal("rotation invalidated pass")
	}
}

func TestV2ReloadDuringRequest(t *testing.T) {
	c := coordinator(t)
	entered, release := make(chan struct{}), make(chan struct{})
	s, p := waveProxy(t, c, shield.Config{}, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/inflight" {
			close(entered)
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
		}
		fmt.Fprint(w, "ok")
	})
	done := make(chan bool, 1)
	go func() {
		code, body, err := exchange(s, "GET", "/inflight", "", nil)
		done <- err == nil && code == 200 && string(body) == "ok"
	}()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("origin not reached")
	}
	next := overridePack(t, "behaviors.json", `"challenge_pages": 15`, `"challenge_pages": 2`)
	expectHTTP(t, s, "GET", "/api/items?page=1", "", nil, 200)
	if !p.SetRules(next) || !c.SetRules(next) {
		t.Fatal("reload")
	}
	expectHTTP(t, s, "GET", "/api/items?page=2", "", nil, 429)
	close(release)
	if !<-done {
		t.Fatal("in-flight request interrupted")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "behaviors.json"), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	invalid, err := rules.Load(dir)
	if err == nil || p.SetRules(invalid) || c.SetRules(invalid) || c.Snapshot().RulesHash != next.Hash() || c.Snapshot().RulesVersion != "2.0" {
		t.Fatal("invalid reload replaced rules")
	}
	expectHTTP(t, s, "GET", "/api/items?page=3", "", nil, 429)
}

func TestV2DynamicRemediation(t *testing.T) {
	var mu sync.Mutex
	var items []map[string]string
	const addr = "192.0.2.71"
	mock := server(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case strings.HasSuffix(r.URL.Path, "/bulk_operations/op"):
			fmt.Fprint(w, `{"success":true,"result":{"status":"completed"}}`)
		case r.Method == "GET":
			json.NewEncoder(w).Encode(map[string]any{"success": true, "result": items})
		case r.Method == "POST":
			if json.NewDecoder(r.Body).Decode(&items) != nil || len(items) != 1 || items[0]["ip"] != addr {
				t.Error("unexpected dynamic address")
				w.WriteHeader(400)
				return
			}
			items[0]["id"] = "owned"
			fmt.Fprint(w, `{"success":true,"result":{"operation_id":"op"}}`)
		default:
			w.WriteHeader(405)
		}
	}))
	file := filepath.Join(t.TempDir(), "deny.geo")
	resolver := remediate.NewIPResolver(128)
	d := dispatch(t, remediate.Config{Resolver: resolver, Cloudflare: &remediate.CloudflareConfig{Tenant: "local", AccountID: "account", ListID: "list", BaseURL: mock.URL, APIToken: "fixture", AllowDynamicIP: true}, Blockfile: &remediate.BlockfileConfig{Scope: enforce.Network, Tenant: "local", Path: file, Format: "geo", AllowDynamicIP: true}})
	c := waveCoordinator(t, live.Options{Mode: enforce.ModeEnforce, NetworkRemediation: true, OnAction: d.OnAction})
	s, _ := waveProxy(t, c, shield.Config{IPResolver: resolver, TrustedProxies: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}}, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(404) })
	for i := 1; i <= 40; i++ {
		status := 404
		if i >= 25 {
			status = 429
		}
		if i == 40 {
			status = 403
		}
		expectHTTP(t, s, "GET", "/api/v2/p"+strconv.Itoa(i), "", map[string]string{"X-Forwarded-For": addr}, status)
	}
	wait(t, d, false)
	data, err := os.ReadFile(file)
	if err != nil || !strings.Contains(string(data), addr+" 1;") {
		t.Fatal("dynamic geo or list update missing")
	}
	applied := map[string]int{}
	for _, r := range d.Receipts() {
		if r.Scope != enforce.Network {
			t.Fatal("incorrect remediation scope")
		}
		if r.State == "applied" {
			applied[r.Adapter]++
		}
	}
	if applied["cloudflare"] != 1 || applied["blockfile"] != 1 {
		t.Fatal("missing or duplicate dynamic IP action", applied)
	}
}

func TestV2GatewayRecords(t *testing.T) {
	db := store.NewMemory(32)
	defer db.Close()
	c := waveCoordinator(t, live.Options{Mode: enforce.ModeEnforce, Budgets: db})
	g, err := gateway.New("", "envoy", []byte("fixture"), shield.Config{Tenant: "local", TrustedProxies: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}, SessionHeader: "X-Session"}, c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.Close)
	s := server(t, g)
	req, err := http.NewRequest("GET", s.URL+"/v1/authorize/envoy/api/items?page=1", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Trailglass-Auth", "Bearer fixture")
	req.Header.Set("X-Session", "reader")
	resp, err := s.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatal(resp.StatusCode)
	}
	body := fmt.Sprintf(`{"session_ref":"reader","request_id":%q,"record_count":501,"sensitive_key_hits":4,"status":200}`, resp.Header.Get("X-Trailglass-Request"))
	expectHTTP(t, s, "POST", "/v1/observe", body, map[string]string{"Authorization": "Bearer fixture"}, 202)
	snap := c.Snapshot()
	if len(snap.ActiveBlocks) != 1 || snap.ActiveBlocks[0].Reason != enforce.ExfilBlock || snap.Counters["store_errors"] != 0 {
		t.Fatal("gateway observation not settled")
	}
}

func TestV2InflightAndWarnings(t *testing.T) {
	db := store.NewMemory(128)
	defer db.Close()
	c := waveCoordinator(t, live.Options{Mode: enforce.ModeEnforce, Budgets: db})
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	r := live.RequestFacts{Tenant: "local", SessionRef: "reader", RouteTemplate: "/api/records", Method: "GET", PageSize: 5, IsChallengeEligible: true}
	var first live.Decision
	for i := range 9 {
		d := c.Decide(ctx, r)
		if i == 0 {
			first = d
		}
		if i < 8 && (d.ReservedCost != 5 || d.Action != enforce.ActionAllow) || i == 8 && d.Action != enforce.ActionChallenge {
			t.Fatalf("incorrect inflight admission at %d", i)
		}
	}
	f := r.Response()
	f.Status, f.RecordCount = 200, 250
	f.ReservedCost, f.BudgetRouteKey, f.BudgetWindow = first.ReservedCost, first.BudgetRouteKey, first.BudgetWindow
	c.Observe(f)
	if d := c.Decide(ctx, r); d.Action != enforce.ActionChallenge || d.ReasonCodes[0] != enforce.ExfilChallenge {
		t.Fatal("missing warning")
	}
	r.PoWPassed = true
	if d := c.Decide(ctx, r); d.ReservedCost != 5 {
		t.Fatal("settlement did not free slot")
	}
}

func TestV2ResponseOnlyEscalation(t *testing.T) {
	for _, reason := range []string{enforce.DeniedSweep, enforce.PathSweepBlock} {
		t.Run(reason, func(t *testing.T) {
			actions := make(chan live.Decision, 4)
			c := waveCoordinator(t, live.Options{Mode: enforce.ModeEnforce, NetworkRemediation: true, OnAction: func(d live.Decision) { actions <- d }})
			for i := 1; i <= 42; i++ {
				f := live.ResponseFacts{Tenant: "local", NetworkRef: "network", FingerprintRef: "client", Status: 404, PathHash: uint64(i)}
				if reason == enforce.DeniedSweep {
					f.Status, f.ObjectID, f.RouteTemplate = 403, strconv.Itoa(i), "/api/items/{id}"
				}
				c.Observe(f)
			}
			snap := c.Snapshot()
			if len(snap.RecentDecisions) != 1 || snap.TotalRequests != 0 || snap.Blocked != 0 || len(snap.ActiveBlocks) != 1 {
				t.Fatal("response deduplication or request accounting")
			}
			c.Close()
			if len(actions) != 2 {
				t.Fatal("expected exactly one response action per scope")
			}
			for _, scope := range []enforce.Scope{enforce.FingerprintNet, enforce.Network} {
				d := <-actions
				if d.Scope != scope || d.ReasonCodes[0] != reason || d.Action != enforce.ActionBlock || scope == enforce.Network && d.TargetRef != "network" {
					t.Fatal("wrong response escalation")
				}
			}
		})
	}
}

func TestV2HTTP2Reservation(t *testing.T) {
	db := store.NewMemory(32)
	t.Cleanup(func() { db.Close() })
	c := waveCoordinator(t, live.Options{Mode: enforce.ModeEnforce, Budgets: db})
	entered, release := make(chan struct{}, 8), make(chan struct{})
	s, _ := waveProxy(t, c, shield.Config{}, func(w http.ResponseWriter, r *http.Request) {
		entered <- struct{}{}
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		w.WriteHeader(204)
	})
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	results := make(chan bool, 8)
	for range 8 {
		go func() {
			resp, err := s.Client().Get(s.URL + "/api/items")
			if err != nil {
				results <- false
				return
			}
			resp.Body.Close()
			results <- resp.ProtoMajor == 2 && resp.StatusCode == 204
		}()
	}
	deadline := time.After(3 * time.Second)
	for range 8 {
		select {
		case <-entered:
		case <-deadline:
			t.Fatal("missing in-flight request")
		}
	}
	expectHTTP(t, s, "GET", "/api/items", "", nil, 429)
	close(release)
	for range 8 {
		if !<-results {
			t.Fatal("expected HTTP/2 with 204")
		}
	}
	expectHTTP(t, s, "GET", "/api/items", "", nil, 204)
}

func TestV2RouteOverridesAndExemptions(t *testing.T) {
	pack := overridePack(t, "behaviors.json", `"route_overrides": []`, `"route_overrides": [
 {"path_prefix":"/api/items","challenge_pages":2,"block_pages":3,"challenge_records":4,"block_records":5},
 {"path_prefix":"/api/","challenge_pages":6,"block_pages":7,"challenge_records":8,"block_records":9}
 ]`)
	db := store.NewMemory(64)
	t.Cleanup(func() { db.Close() })
	c := waveCoordinator(t, live.Options{Mode: enforce.ModeEnforce, Rules: pack, Budgets: db})
	if !c.AddAllowlist(enforce.Target{Tenant: "local", Scope: enforce.Session, Ref: "listed"}, time.Minute) {
		t.Fatal("allowlist")
	}
	cfg := shield.Config{SessionHeader: "X-Session", WorkloadHeader: "X-Workload", TrustedProxies: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}}
	s, _ := waveProxy(t, c, cfg, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/api/items/records" {
			fmt.Fprint(w, `[1,2,3,4,5]`)
			return
		}
		fmt.Fprint(w, `[]`)
	})
	for _, tc := range []struct {
		session, workload string
		want              []int
	}{
		{"interactive", "", []int{200, 200, 429, 403}},
		{"listed", "", []int{200, 200, 200, 200}},
		{"batch", "authorized_batch", []int{200, 200, 200, 200}},
	} {
		h := map[string]string{"X-Session": tc.session, "X-Workload": tc.workload}
		for i, page := range []string{"1", "1", "2", "3"} {
			expectHTTP(t, s, "GET", "/api/items?page="+page, "", h, tc.want[i])
		}
	}
	for _, session := range []string{"listed", "records"} {
		h := map[string]string{"X-Session": session}
		expectHTTP(t, s, "GET", "/api/items/records", "", h, 200)
		want := 403
		if session == "listed" {
			want = 200
		}
		expectHTTP(t, s, "GET", "/health", "", h, want)
	}
	if len(c.Snapshot().ActiveBlocks) != 2 {
		t.Fatal("unexpected scope or override selection")
	}
}

func TestV2SharedWarning(t *testing.T) {
	db := store.NewMemory(32)
	t.Cleanup(func() { db.Close() })
	opts := live.Options{Mode: enforce.ModeEnforce, Budgets: db}
	a, b := waveCoordinator(t, opts), waveCoordinator(t, opts)
	r := live.RequestFacts{Tenant: "local", SessionRef: "reader", Method: "GET", RouteTemplate: "/api/items", IsChallengeEligible: true}
	d := a.Decide(t.Context(), r)
	f := r.Response()
	f.ReservedCost, f.BudgetRouteKey, f.BudgetWindow = d.ReservedCost, d.BudgetRouteKey, d.BudgetWindow
	f.Status, f.RecordCount = 200, 250
	a.Observe(f)
	a.Snapshot()
	for range 10 {
		if d := b.Decide(t.Context(), r); d.Action != enforce.ActionChallenge || d.ReservedCost != 0 {
			t.Fatal("shared warning lost or slot leaked")
		}
	}
	r.PoWPassed = true
	if d := b.Decide(t.Context(), r); d.Action != enforce.ActionAllow || d.ReservedCost != 1 {
		t.Fatal("challenge consumed budget")
	}
}

func TestV2BrotliPreferenceStillTripsD10(t *testing.T) {
	const advertised = "gzip, deflate, br, zstd"
	payload := "[" + strings.Repeat("1,", 499) + "1]"
	for _, disabled := range []bool{false, true} {
		t.Run(fmt.Sprintf("disabled=%t", disabled), func(t *testing.T) {
			c := waveCoordinator(t, live.Options{Mode: enforce.ModeEnforce})
			s, _ := waveProxy(t, c, shield.Config{DisableAcceptEncodingNormalization: disabled}, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if strings.Contains(r.Header.Get("Accept-Encoding"), "br") {
					w.Header().Set("Content-Encoding", "br")
					// Static Brotli stream for the JSON array [1].
					w.Write([]byte{0x0b, 0x01, 0x80, '[', '1', ']', 0x03})
					return
				}
				if r.Header.Get("Accept-Encoding") != "gzip" {
					t.Error("unexpected upstream encoding")
				}
				w.Header().Set("Content-Encoding", "gzip")
				z := gzip.NewWriter(w)
				if _, err := io.WriteString(z, payload); err != nil {
					t.Error(err)
				}
				if err := z.Close(); err != nil {
					t.Error(err)
				}
			})
			req, err := http.NewRequest("GET", s.URL+"/api/items?page=1", nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Accept-Encoding", advertised)
			req.Header.Set("Cookie", "sid=reader")
			resp, err := s.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			wire, err := io.ReadAll(resp.Body)
			if err != nil || resp.StatusCode != 200 {
				t.Fatal("invalid response", err)
			}
			if disabled {
				if resp.Header.Get("Content-Encoding") != "br" {
					t.Fatal("opt-out lost")
				}
				got := c.Profile().Routes
				if len(got) != 1 || got[0].SkippedResponses != 1 || got[0].Samples != 0 {
					t.Fatal(got)
				}
				return
			}
			if resp.Header.Get("Content-Encoding") != "gzip" {
				t.Fatal("client did not receive gzip")
			}
			z, err := gzip.NewReader(bytes.NewReader(wire))
			if err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(z)
			if z.Close() != nil || err != nil || string(got) != payload {
				t.Fatal("gzip content changed")
			}
			expectHTTP(t, s, "GET", "/api/items?page=2", "", map[string]string{"Cookie": "sid=reader", "Accept-Encoding": advertised}, 403)
			snap := c.Snapshot()
			if len(snap.ActiveBlocks) != 1 || snap.ActiveBlocks[0].Reason != enforce.ExfilBlock || snap.RecentDecisions[len(snap.RecentDecisions)-1].DetectorID != "D10" {
				t.Fatal("D10 did not trip")
			}
		})
	}
}
