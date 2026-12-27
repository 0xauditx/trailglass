package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/inspect"
	"github.com/0xauditx/trailglass/internal/live"
	"github.com/0xauditx/trailglass/internal/rules"
	"github.com/0xauditx/trailglass/internal/shield"
	"github.com/0xauditx/trailglass/internal/state"
	"github.com/0xauditx/trailglass/internal/store"
	embedded "github.com/0xauditx/trailglass/rules"
)

func gate(t *testing.T) *Server {
	t.Helper()
	c, err := live.New(live.Options{Mode: enforce.ModeEnforce, SweepThreshold: 2, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	cfg := shield.Config{Tenant: "local", TrustedProxies: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}, SessionHeader: "X-Session-Ref", DecoyPaths: enforce.DefaultDecoyPaths}
	s, err := New("", "envoy", []byte("test-only"), cfg, c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s
}

func request(endpoint, uri string) *http.Request {
	r := httptest.NewRequest("GET", endpoint, nil)
	r.RemoteAddr = "127.0.0.1:1000"
	r.Header.Set("Authorization", "Bearer test-only")
	r.Header.Set("X-Forwarded-Method", "POST")
	r.Header.Set("X-Forwarded-Uri", uri)
	r.Header.Set("X-Forwarded-For", "192.0.2.10, 192.0.2.20")
	r.Header.Set("X-Session-Ref", "example")
	return r
}

func TestAdapters(t *testing.T) {
	for _, adapter := range []string{"envoy", "nginx", "traefik"} {
		t.Run(adapter, func(t *testing.T) {
			s := gate(t)
			for i := 1; i <= 4; i++ {
				endpoint := "/v1/authorize/" + adapter
				r := request(endpoint, fmt.Sprintf("/api/users/%d", i))
				if i == 2 {
					r.URL.Path = "/v1/authorize"
					r.Header.Set("X-Trailglass-Adapter", adapter)
					r.Method = "POST"
				}
				if i == 4 {
					s.coord.AddBlock(enforce.Target{Tenant: "local", Scope: enforce.Session, Ref: "example"}, time.Minute)
				}
				w := httptest.NewRecorder()
				s.ServeHTTP(w, r)
				status, action := 200, "allow"
				if i == 3 {
					status, action = 429, "challenge"
					if adapter == "nginx" {
						status = 403
					}
					if w.Header().Get("X-Trailglass-Challenge") == "" {
						t.Fatal("missing proof")
					}
				}
				if i == 4 {
					status, action = 403, "block"
				}
				if w.Code != status || w.Header().Get("X-Trailglass-Action") != action || w.Header().Get("X-Trailglass-Decision") == "" {
					t.Fatal(i, w.Code, w.Header())
				}
			}
		})
	}
}

func TestTrustedOnly(t *testing.T) {
	s := gate(t)
	r := request("/v1/authorize/traefik", "/.env")
	req, _, _ := s.adapt(r)
	if req.Method != "POST" || req.URL.Path != "/.env" || s.edge.ClientIP(req).String() != "192.0.2.20" {
		t.Fatal("trusted metadata")
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != 403 || w.Header().Get("X-Trailglass-Action") != "decoy_isolate" {
		t.Fatal("decoy authorized upstream")
	}
	r.RemoteAddr = "192.0.2.1:1000"
	req, _, _ = s.adapt(r)
	if req.Method != "GET" || req.URL.Path != "/" || s.edge.ClientIP(req) != shield.Peer(r) || s.edge.Facts(req).SessionRef == "example" {
		t.Fatal("spoof")
	}
	w = httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatal(w.Code)
	}
}

func authorizeID(t *testing.T, s *Server, path string) string {
	t.Helper()
	w := httptest.NewRecorder()
	s.ServeHTTP(w, request("/v1/authorize", path))
	id := w.Header().Get("X-Trailglass-Request")
	if w.Code != 200 || id == "" {
		t.Fatal("authorize", w.Code)
	}
	return id
}

func TestObserve(t *testing.T) {
	s := gate(t)
	if _, err := New("0.0.0.0:8080", "envoy", nil, shield.Config{Tenant: "local"}, s.coord); err == nil {
		t.Fatal("public without token")
	}
	id := authorizeID(t, s, "/api/items")
	for _, tc := range []struct {
		auth, tenant string
		code         int
	}{{"", "local", 401}, {"Bearer test-only", "other", 400}, {"Bearer test-only", "local", 202}} {
		body := fmt.Sprintf(`{"tenant":%q,"session_ref":"example","request_id":%q,"status":403,"trusted_violation":true,"policy_violation_ref":"p1"}`, tc.tenant, id)
		r := httptest.NewRequest("POST", "/v1/observe", bytes.NewBufferString(body))
		r.Header.Set("Authorization", tc.auth)
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != tc.code {
			t.Fatal(w.Code)
		}
	}
	d := s.coord.Decide(context.Background(), live.RequestFacts{Tenant: "local", SessionRef: "example"})
	if d.Action != enforce.ActionBlock || d.DetectorID != "D03" {
		t.Fatal(d)
	}
}

func TestDedicatedAuthPreservesHoney(t *testing.T) {
	s := gate(t)
	r := request("/v1/authorize/nginx", "/.env")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != 403 || w.Result().Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal(w.Code)
	}
	_, key, ok := bytes.Cut(w.Body.Bytes(), []byte("ADMIN_API_KEY="))
	if !ok {
		t.Fatal("no honey key")
	}
	r = request("/v1/authorize/nginx", "/api/v1/profile")
	r.Header.Del("X-Session-Ref")
	r.Header.Set("X-Trailglass-Auth", "Bearer test-only")
	r.Header.Set("Authorization", "Bearer "+string(bytes.TrimSpace(key)))
	w = httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != 403 || w.Header().Get("X-Trailglass-Action") != "block" || w.Header().Get("X-Trailglass-Session") != "" {
		t.Fatal(w.Code)
	}
	b := s.coord.Snapshot().ActiveBlocks
	if len(b) != 1 || b[0].Scope != enforce.FingerprintNet || b[0].Ref != w.Header().Get("X-Trailglass-Fingerprint") {
		t.Fatal(b)
	}
}

func TestPerimeterObservation(t *testing.T) {
	s := gate(t)
	for _, ref := range []string{"network_ref", "fingerprint_ref"} {
		body := fmt.Sprintf(`{"%s":"anon","request_id":%q,"status":403}`, ref, authorizeID(t, s, "/api/items"))
		r := httptest.NewRequest("POST", "/v1/observe", bytes.NewBufferString(body))
		r.Header.Set("X-Trailglass-Auth", "Bearer test-only")
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != 202 {
			t.Fatal(w.Code)
		}
	}
}

func TestCredentialAuthorizationAndObservation(t *testing.T) {
	c, err := live.New(live.Options{Mode: enforce.ModeEnforce, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	s, err := New("", "envoy", []byte("test-only"), shield.Config{Tenant: "local", CredentialHeaders: []string{"default"}}, c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	authorize := func() *httptest.ResponseRecorder {
		r := request("/v1/authorize", "/api/items")
		r.Header.Set("X-Trailglass-Auth", "Bearer test-only")
		r.Header.Set("Authorization", "Bearer example-client")
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w
	}
	w := authorize()
	digest := w.Header().Get("X-Trailglass-Credential")
	if w.Code != 200 || !enforce.ValidCredentialRef(digest) || w.Header().Get("X-Trailglass-Session") != "" {
		t.Fatal("wrong external identity")
	}
	observe := func(ref string) int {
		body := fmt.Sprintf(`{"request_id":%q,"credential_ref":%q,"status":403,"trusted_violation":true,"policy_violation_ref":"p1"}`, w.Header().Get("X-Trailglass-Request"), ref)
		r := httptest.NewRequest("POST", "/v1/observe", bytes.NewBufferString(body))
		r.Header.Set("Authorization", "Bearer test-only")
		result := httptest.NewRecorder()
		s.ServeHTTP(result, r)
		return result.Code
	}
	if observe("example-client") != 400 || observe(digest) != 202 || authorize().Code != 403 {
		t.Fatal("credential observation scope not enforced")
	}
	r := request("/v1/authorize", "/api/items")
	out := httptest.NewRecorder()
	s.ServeHTTP(out, r)
	if out.Code != 200 || out.Header().Get("X-Trailglass-Credential") != "" {
		t.Fatal("gateway authentication used for client correlation")
	}
}

func TestObserveMeasurements(t *testing.T) {
	s := gate(t)
	check := func(fields string, want int) {
		t.Helper()
		body := fmt.Sprintf(`{"request_id":%q,"session_ref":"reader","status":200,%s}`, authorizeID(t, s, "/api/items"), fields)
		r := httptest.NewRequest("POST", "/v1/observe", strings.NewReader(body))
		r.Header.Set("X-Trailglass-Auth", "Bearer test-only")
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != want {
			t.Errorf("%s: got %d, want %d", fields, w.Code, want)
		}
	}
	for _, fields := range []string{
		`"bytes_observed":-1`, `"sensitive_field_density":-0.1`, `"sensitive_field_density":1.1`,
		`"sensitive_field_density":NaN`, `"sensitive_field_density":1e999`, `"skipped_reason":"custom"`,
	} {
		check(fields, 400)
	}
	for _, reason := range []string{"", "head", "upgrade", "no_body", "sse", "byte_only", "non_json", "unsupported_encoding", "global_budget_exceeded", "other"} {
		check(fmt.Sprintf(`"skipped_reason":%q,"sensitive_field_density":1,"bytes_observed":0`, reason), 202)
	}
}

func TestShieldGatewayParity(t *testing.T) {
	data, err := embedded.Builtin.ReadFile("behaviors.json")
	if err != nil {
		t.Fatal(err)
	}
	raw := strings.NewReplacer(
		`"challenge_records": 250`, `"challenge_records": 2, "challenge_bytes": 64, "block_bytes": 128`,
		`"block_records": 500`, `"block_records": 3`,
		`"exemptions": []`, `"exemptions": [{"id":"job","paths":["/api/batch"],"detectors":["D10"],"reason":"scheduled"}]`,
	).Replace(string(data))
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "behaviors.json"), []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	pack, err := rules.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	next, err := rules.Load("")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, path, media, body string
		records                 int
		block                   bool
		truncated, skipped      uint64
	}{
		{"records", "/api/export", "application/json", `[{"email":1},{},{}]`, 3, true, 0, 0},
		{"bytes", "/api/export", "application/json", "[]" + strings.Repeat(" ", 126), 0, true, 0, 0},
		{"truncated", "/api/export", "application/json", `[{},{"data":"` + strings.Repeat("x", 65536) + `"}]`, 1, true, 1, 0},
		{"skipped", "/api/export", "text/plain", strings.Repeat("x", 128), 0, true, 0, 1},
		{"exempt", "/api/batch", "application/json", "[" + strings.Repeat("{},", 500) + "{}]", 501, false, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			coordinator := func() *live.Coordinator {
				db := store.NewMemory(16)
				t.Cleanup(func() { db.Close() })
				c, err := live.New(live.Options{Mode: enforce.ModeEnforce, Rules: pack, Budgets: db, Timeout: time.Second})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(c.Close)
				return c
			}
			cfg := shield.Config{Tenant: "local", Rules: pack, TrustedProxies: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}, SessionHeader: "X-Session-Ref"}
			direct, external := coordinator(), coordinator()
			origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", tc.media)
				_, _ = io.WriteString(w, tc.body)
			}))
			defer origin.Close()
			proxy, err := shield.New(origin.URL, cfg, direct)
			if err != nil {
				t.Fatal(err)
			}
			defer proxy.Close()
			s, err := New("", "envoy", []byte("test-only"), cfg, external)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(s.Close)
			// A split publication must still use the edge's admission thresholds.
			if !direct.SetRules(next) || !external.SetRules(next) {
				t.Fatal("reload")
			}
			target := tc.path + "?page=1"
			r := request(target, target)
			r.Header.Del("Authorization")
			w := httptest.NewRecorder()
			proxy.ServeHTTP(w, r)
			if w.Code != 200 || w.Body.String() != tc.body {
				t.Fatal("forwarding", w.Code)
			}
			auth := request("/v1/authorize", target)
			auth.Header.Set("X-Forwarded-Method", "GET")
			w = httptest.NewRecorder()
			s.ServeHTTP(w, auth)
			if w.Code != 200 || !s.SetRules(next) {
				t.Fatal("authorization or reload", w.Code)
			}
			id := w.Header().Get("X-Trailglass-Request")
			key := state.Key{Tenant: "local", ID: id}
			s.pendingMu.Lock()
			s.pending.Advance(time.Now().Add(90 * time.Second))
			p, ok := s.pending.Peek(key)
			s.pendingMu.Unlock()
			if !ok || p.admission.Rules() != pack || (p.facts.ReservedCost == 0) != (tc.name == "exempt") {
				t.Fatal("lost pending context")
			}
			// The observer supplies measurements only. Request metadata wins.
			v := live.ResponseFacts{RequestID: id, SessionRef: "different", RouteTemplate: "/different", Status: 200}
			resp := &http.Response{Request: r, StatusCode: 200, Header: http.Header{"Content-Type": {tc.media}}, Body: io.NopCloser(strings.NewReader(tc.body))}
			inspect.WrapBody(resp, inspect.Options{}, func(sum inspect.Summary) {
				v.BytesObserved, v.RecordCount = sum.BytesObserved, sum.RecordCount
				v.Truncated, v.SkippedReason = sum.Truncated, sum.SkippedReason
				v.SensitiveKeyHits, v.SensitiveFieldDensity = sum.SensitiveKeyHits, sum.SensitiveFieldDensity
			})
			_, err = io.Copy(io.Discard, resp.Body)
			if closeErr := resp.Body.Close(); err != nil || closeErr != nil {
				t.Fatal(err, closeErr)
			}
			body, err := json.Marshal(v)
			if err != nil {
				t.Fatal(err)
			}
			obs := httptest.NewRequest("POST", "/v1/observe", bytes.NewReader(body))
			obs.Header.Set("X-Trailglass-Auth", "Bearer test-only")
			w = httptest.NewRecorder()
			s.ServeHTTP(w, obs)
			if w.Code != 202 || s.MetricsSnapshot().Pending != 0 {
				t.Fatal("observe", w.Code)
			}
			profiles := direct.Profile().Routes
			if got := external.Profile().Routes; !slices.Equal(got, profiles) {
				t.Fatal("profiles", profiles, got)
			}
			if tc.name == "exempt" {
				if len(profiles) != 0 {
					t.Fatal("D10-exempt profile", profiles)
				}
			} else if len(profiles) != 1 {
				t.Fatal("missing profile", profiles)
			} else if row := profiles[0]; row.RouteTemplate != tc.path || row.MaxRecords != tc.records || row.MaxBytes != int64(len(tc.body)) || row.TruncatedResponses != tc.truncated || row.SkippedResponses != tc.skipped {
				t.Fatal(row)
			}
			for _, c := range []*live.Coordinator{direct, external} {
				snap := c.Snapshot()
				if snap.Counters["d10_records_inspected"] != uint64(tc.records) || snap.Counters["d10_sensitive_key_hits"] != uint64(v.SensitiveKeyHits) || snap.D10ResponsesSkipped["non_json"] != tc.skipped || snap.Counters["store_errors"] != 0 {
					t.Fatal(snap.Counters)
				}
				if (len(snap.ActiveBlocks) > 0) != tc.block || tc.block && (snap.ActiveBlocks[0].Reason != enforce.ExfilBlock || snap.ActiveBlocks[0].Ref != "example") {
					t.Fatal(snap.ActiveBlocks)
				}
			}
		})
	}
}

func TestBudgetHeadersForAdapters(t *testing.T) {
	dir := t.TempDir()
	raw, err := embedded.Builtin.ReadFile("behaviors.json")
	if err != nil {
		t.Fatal(err)
	}
	raw = bytes.Replace(raw, []byte(`"d10_exfil_budget": {`), []byte(`"d10_exfil_budget": {"block_scope":"route","api_warning":"observe",`), 1)
	if err := os.WriteFile(filepath.Join(dir, "behaviors.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	pack, err := rules.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	db := store.NewMemory(32)
	defer db.Close()
	c, err := live.New(live.Options{Mode: enforce.ModeEnforce, Budgets: db, Rules: pack, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	s, err := New("", "envoy", []byte("test-only"), shield.Config{Tenant: "local", Rules: pack, TrustedProxies: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}, SessionHeader: "X-Session-Ref"}, c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	for range pack.DetectorRules().ExfilBudget.MaxInflightPerScope {
		a := c.Admit(t.Context(), live.RequestFacts{Tenant: "local", SessionRef: "example", Method: "GET", RouteTemplate: "/api/pending"})
		if !a.HasLease() {
			t.Fatal("missing inflight lease")
		}
	}
	c.EnableBudgetView()
	s.coord.Observe(live.ResponseFacts{Tenant: "local", SessionRef: "example", RouteTemplate: "/api/export", RecordCount: 500, Status: 200})
	for adapter, want := range map[string]int{"nginx": 403, "traefik": 429, "envoy": 429} {
		for _, tc := range []struct{ path, unit, code, wait string }{
			{"/api/export", "records", "export_budget_exhausted", "60"},
			{"/api/items?limit=501", "request_too_large", "export_request_too_large", ""},
			{"/api/pending", "inflight", "export_concurrency_limit", "1"},
		} {
			r := request("/v1/authorize/"+adapter, tc.path)
			w := httptest.NewRecorder()
			s.ServeHTTP(w, r)
			h := w.Header()
			if w.Code != want || h.Get("X-Trailglass-Budget-Scope") != "route" || h.Get("X-Trailglass-Budget-Unit") != tc.unit || h.Get("Retry-After") != tc.wait || h.Get("X-Trailglass-Action") != "block" {
				t.Fatal(adapter, tc.unit, w.Code)
			}
			for _, name := range []string{"Session", "Credential", "Fingerprint", "Challenge"} {
				if h.Get("X-Trailglass-"+name) != "" {
					t.Fatalf("%s disclosed %s", adapter, name)
				}
			}
			var res map[string]any
			if json.Unmarshal(w.Body.Bytes(), &res) != nil || res["error"] != tc.code || res["decision_id"] != h.Get("X-Trailglass-Decision") || (tc.wait == "" && len(res) != 2) || strings.Contains(w.Body.String(), "example") {
				t.Fatal("unsafe or invalid JSON")
			}
		}
	}

	// A temporarily allowed gateway request carries no lease. The original
	// admission must still follow the observation after a revoke.
	b := c.Budgets()
	if len(b.Rows) != 3 {
		t.Fatal(b)
	}
	var ref string
	for _, row := range b.Rows {
		if row.RouteTemplate == "/api/export" {
			ref = row.ClientRef
		}
	}
	a, err := c.CreateRouteAllowance("local", b.RulesHash, ref, "/api/export", "incident", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, request("/v1/authorize/envoy", "/api/export"))
	if w.Code != 200 {
		t.Fatal(w.Code)
	}
	if _, err := c.RevokeRouteAllowance("local", a.AllowanceID); err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(live.ResponseFacts{RequestID: w.Header().Get("X-Trailglass-Request"), SessionRef: "example", RouteTemplate: "/api/export", Status: 200, RecordCount: 900})
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("POST", "/v1/observe", bytes.NewReader(body))
	r.Header.Set("Authorization", "Bearer test-only")
	w = httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != 202 {
		t.Fatal(w.Code)
	}
	if p := c.Profile(); len(p.Routes) != 1 || p.Routes[0].MaxRecords != 500 {
		t.Fatal(p)
	}
	for _, row := range c.Budgets().Rows {
		if row.RouteTemplate == "/api/export" && row.RecordsObserved == 1400 {
			return
		}
	}
	t.Fatal("allowed observations missing")
}
