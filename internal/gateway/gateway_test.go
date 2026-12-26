package gateway

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/live"
	"github.com/0xauditx/trailglass/internal/shield"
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

func TestObserve(t *testing.T) {
	s := gate(t)
	if _, err := New("0.0.0.0:8080", "envoy", nil, shield.Config{Tenant: "local"}, s.coord); err == nil {
		t.Fatal("public without token")
	}
	for _, tc := range []struct {
		auth, tenant string
		code         int
	}{{"", "local", 401}, {"Bearer test-only", "other", 400}, {"Bearer test-only", "local", 202}} {
		body := fmt.Sprintf(`{"tenant":%q,"session_ref":"example","request_id":"r1","status":403,"trusted_violation":true,"policy_violation_ref":"p1"}`, tc.tenant)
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
		body := fmt.Sprintf(`{"%s":"anon","request_id":"obs","status":403}`, ref)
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
