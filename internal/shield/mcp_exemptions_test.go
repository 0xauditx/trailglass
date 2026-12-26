package shield

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/live"
	"github.com/0xauditx/trailglass/internal/rules"
	embedded "github.com/0xauditx/trailglass/rules"
)

func TestMCPTransportSession(t *testing.T) {
	c, err := live.New(live.Options{Mode: enforce.ModeEnforce, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	cfg := Config{Tenant: "tenant", NetworkKey: bytes.Repeat([]byte{1}, 32)}
	e, err := NewEdge(cfg, c)
	if err != nil {
		t.Fatal(err)
	}
	const transport = "client-transport-example"
	mac := hmac.New(sha256.New, cfg.NetworkKey)
	mac.Write([]byte("mcp-session-v1:tenant\x00" + transport))
	want := "mcp_" + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	var prev string
	for i := 1; i <= 40; i++ {
		req := httptest.NewRequest("POST", "/mcp", strings.NewReader(`{"jsonrpc":"2.0","method":"resources/read","params":{"uri":"demo://catalog"}}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Mcp-Session-Id", transport)
		req.RemoteAddr = fmt.Sprintf("[2001:db8:%x::1]:443", i)
		f := e.Facts(req)
		if err := req.Body.Close(); err != nil {
			t.Fatal(err)
		}
		if f.SessionRef != "" || f.CredentialRef != "" || f.MCPSessionRef != want || f.NetworkRef == prev || !strings.HasPrefix(f.ScopeKey(), "fp.") || f.MCPResourceReads != 1 || strings.Contains(fmt.Sprintf("%+v", f), transport) {
			t.Fatal("unexpected transport identity or request signals", i)
		}
		prev = f.NetworkRef
		d := c.Decide(t.Context(), f)
		action := enforce.ActionAllow
		if i >= 20 {
			action = enforce.ActionChallenge
		}
		if i == 40 {
			action = enforce.ActionBlock
		}
		if d.Action != action || d.Degraded || !d.ExpiresAt.IsZero() || d.Scope != enforce.FingerprintNet || d.TargetRef == want || i >= 20 && d.DetectorID != "D11" {
			t.Fatalf("read %d: %+v", i, d)
		}
	}
	req := httptest.NewRequest("GET", "/api/profile", nil)
	req.Header.Set("Mcp-Session-Id", transport)
	if d := c.Decide(t.Context(), e.Facts(req)); d.Action != enforce.ActionAllow {
		t.Fatal(d)
	}
	snap := c.Snapshot()
	raw, err := json.Marshal(snap)
	if err != nil || len(snap.ActiveBlocks) != 0 || bytes.Contains(raw, []byte(transport)) || bytes.Contains(raw, []byte(want)) {
		t.Fatal("unexpected transport restriction or disclosure", err)
	}
	cfg.Tenant = "another"
	cfg.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	cfg.SessionHeader = "Mcp-Session-Id"
	other, err := NewEdge(cfg, c)
	if err != nil {
		t.Fatal(err)
	}
	if f := other.Facts(req); f.SessionRef != "" || f.MCPSessionRef == "" || f.MCPSessionRef == want {
		t.Fatal("transport promoted to trusted session or reused across tenants")
	}
	cfg.SessionHeader = ""
	cfg.CredentialHeaders = []string{"Mcp-Session-Id"}
	other, err = NewEdge(cfg, c)
	if err != nil {
		t.Fatal(err)
	}
	if f := other.Facts(req); f.CredentialRef != "" || f.SessionRef != "" {
		t.Fatal("transport used as a policy target")
	}
	req.Header.Add("Mcp-Session-Id", "duplicate")
	if e.Facts(req).MCPSessionRef != "" {
		t.Fatal("ambiguous header")
	}
}

func TestEdgeExemptionScope(t *testing.T) {
	dir := t.TempDir()
	data, err := embedded.Builtin.ReadFile("behaviors.json")
	if err != nil {
		t.Fatal(err)
	}
	data = bytes.Replace(data, []byte(`"exemptions": []`), []byte(`"exemptions": [
 {"id":"expired","paths":["/api/*"],"detectors":["D09"],"expires_at":"2000-01-01T00:00:00Z","reason":"expired"},
 {"id":"job","methods":["POST"],"paths":["/api/data/*","/api/exact"],"source_cidrs":["198.51.100.0/24"],"workload_classes":["etl"],"detectors":["D10","D11"],"reason":"scheduled"}
 ]`), 1)
	if err := os.WriteFile(filepath.Join(dir, "behaviors.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	pack, err := rules.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	c, err := live.New(live.Options{Mode: enforce.ModeEnforce, Rules: pack, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	e, err := NewEdge(Config{Tenant: "test", TrustedProxies: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, WorkloadHeader: "X-Workload"}, c)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		method, path, ip, workload string
		match                      bool
	}{
		{"POST", "/api/data/items?x=1", "198.51.100.2", "etl", true},
		{"POST", "/api/exact", "198.51.100.2", "etl", true},
		{"POST", "/api/exact/x", "198.51.100.2", "etl", false},
		{"GET", "/api/data/items", "198.51.100.2", "etl", false},
		{"POST", "/api/database/items", "198.51.100.2", "etl", false},
		{"POST", "/api/data/../other", "198.51.100.2", "etl", false},
		{"POST", "/api/data/items", "203.0.113.2", "etl", false},
		{"POST", "/api/data/items", "198.51.100.2", "other", false},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		req.Header.Set("X-Forwarded-For", tc.ip)
		req.Header.Set("X-Workload", tc.workload)
		f := e.Facts(req)
		resp := f.Response()
		if strings.Contains(fmt.Sprintf("%+v %+v", f, resp), tc.ip) {
			t.Fatal("client address retained")
		}
		if tc.match != (f.ExemptionID == "job") || resp.ExemptionID != f.ExemptionID || !slices.Equal(resp.ExemptDetectors, f.ExemptDetectors) || tc.match != slices.Equal(f.ExemptDetectors, []string{"D10", "D11"}) || !tc.match && len(f.ExemptDetectors) > 0 {
			t.Fatal("scope mismatch", tc.path)
		}
		req.RemoteAddr = "203.0.113.10:443"
		if e.Facts(req).ExemptionID != "" {
			t.Fatal("trusted unverified headers")
		}
	}
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 10 {
				req := httptest.NewRequest("POST", "/api/exact", nil)
				req.Header.Set("X-Forwarded-For", "198.51.100.2")
				req.Header.Set("X-Workload", "etl")
				f := e.Facts(req)
				f.MCPDetected, f.MCPBatchSize = true, 21
				if d := c.Decide(t.Context(), f); d.Degraded || d.Action != enforce.ActionAllow {
					t.Error("concurrent exemption lost")
				}
				resp := f.Response()
				resp.Status, resp.RecordCount = 200, 501
				c.Observe(resp)
				f.ExemptDetectors[0] = ""
			}
		}()
	}
	wg.Wait()
	if snap := c.Snapshot(); snap.Counters["exemption_hits"] != 40 || len(snap.ActiveBlocks) > 0 || snap.Counters["observation_drops"] != 0 {
		t.Fatal("unexpected exemption accounting")
	}
}
