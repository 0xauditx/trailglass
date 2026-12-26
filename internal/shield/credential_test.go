package shield

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/0xauditx/trailglass/internal/auditlog"
	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/live"
	"github.com/0xauditx/trailglass/internal/remediate"
)

func TestCredentialHeaders(t *testing.T) {
	c, err := live.New(live.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	edge := func(cfg Config) *Edge {
		t.Helper()
		e, err := NewEdge(cfg, c)
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	cfg := Config{Tenant: "tenant", NetworkKey: bytes.Repeat([]byte{1}, 32)}
	req := httptest.NewRequest("GET", "/api/items", nil)
	const sample = "example-client-value"
	req.Header.Set("Authorization", "Bearer "+sample)
	req.Header.Set("X-API-Key", "second-client")
	if f := edge(cfg).Facts(req); f.CredentialRef != "" || f.SessionRef != "" || !strings.HasPrefix(f.ScopeKey(), "fp.") {
		t.Fatal("correlation enabled by default")
	}
	cfg.CredentialHeaders = []string{"authorization", "X-API-Key"}
	e := edge(cfg)
	cfg.CredentialHeaders[0] = "X-Custom"
	derive := hmac.New(sha256.New, cfg.NetworkKey)
	derive.Write([]byte("credential-key-v1:tenant"))
	mac := hmac.New(sha256.New, derive.Sum(nil))
	mac.Write([]byte("credential-scope-v1:" + sample))
	want := "cred_" + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	for _, prefix := range []string{"", " bEaReR  ", "APIkey\t", "ToKeN "} {
		req.Header.Set("Authorization", prefix+sample+" \t")
		f := e.Facts(req)
		if f.CredentialRef != want || f.SessionRef != "" || f.Response().CredentialRef != want || f.ScopeKey() != "credential."+want {
			t.Fatal("incorrect digest, order or trust tier")
		}
	}
	for _, empty := range []string{"", "  ", " Bearer ", "token\t", "Apikey"} {
		req.Header.Set("Authorization", empty)
		req.Header.Set("X-API-Key", "  "+sample+" ")
		if e.Facts(req).CredentialRef != want {
			t.Fatal("empty authorization did not fall through")
		}
		req.Header.Set("X-API-Key", "\t")
		if e.Facts(req).CredentialRef != "" {
			t.Fatal("empty token was correlated")
		}
	}
	req.Header.Add("Authorization", "Bearer "+sample)
	if e.Facts(req).CredentialRef != want {
		t.Fatal("first nonempty value skipped")
	}
	req.Header.Set("X-Custom", sample)
	if edge(cfg).Facts(req).CredentialRef != want {
		t.Fatal("custom header or stable key mismatch")
	}
	cfg.Tenant = "other"
	if edge(cfg).Facts(req).CredentialRef == want {
		t.Fatal("cross-tenant correlation")
	}
	cfg.Tenant = "tenant"
	cfg.NetworkKey[0]++
	if edge(cfg).Facts(req).CredentialRef == want {
		t.Fatal("key change had no effect")
	}
	cfg.NetworkKey[0]--
	cfg.SessionHeader = "X-Session"
	cfg.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	req.RemoteAddr = "192.0.2.1:443"
	req.Header.Set("X-Session", "verified")
	if f := edge(cfg).Facts(req); f.CredentialRef != want || f.ScopeKey() != "session.verified" {
		t.Fatal("trusted session did not win")
	}
	for _, name := range []string{"", "bad name", "X-Custom: " + sample, "X-Client\n", "X-Trailglass-Auth", "x-session", "Cookie", "X-Original-URI"} {
		cfg.CredentialHeaders = []string{name}
		if _, err := NewEdge(cfg, c); err == nil || strings.Contains(err.Error(), sample) {
			t.Fatal("unsafe header configuration or error")
		}
	}
}

func TestCredentialAuditAndNAT(t *testing.T) {
	path := filepath.Join(t.TempDir(), "decisions.jsonl")
	log, err := auditlog.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := log.Close(); err != nil {
			t.Error(err)
		}
	}()
	dispatch, err := remediate.Open(remediate.Config{Notify: []remediate.NotifyConfig{{Kind: "generic", URL: "https://example.invalid"}}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := dispatch.Close(); err != nil {
			t.Error(err)
		}
	}()
	c, err := live.New(live.Options{Mode: enforce.ModeEnforce, Timeout: time.Second, AuditLog: log, OnAction: dispatch.OnAction})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	e, err := NewEdge(Config{Tenant: "tenant", CredentialHeaders: []string{"default"}}, c)
	if err != nil {
		t.Fatal(err)
	}
	const first = "fixture-client-one"
	const second = "fixture-client-two"
	request := func(addr, auth, key string) live.RequestFacts {
		r := httptest.NewRequest("GET", "/api/items", nil)
		r.RemoteAddr = addr
		r.Header.Set("Authorization", auth)
		r.Header.Set("X-API-Key", key)
		return e.Facts(r)
	}
	a := request("192.0.2.1:10", "Bearer "+first, "")
	b := request("192.0.2.1:10", "", second)
	moved := request("198.51.100.2:10", "", first)
	if a.NetworkRef != b.NetworkRef || a.NetworkRef == moved.NetworkRef || a.CredentialRef == b.CredentialRef || a.CredentialRef != moved.CredentialRef || !enforce.ValidCredentialRef(a.CredentialRef) {
		t.Fatal("credential correlation followed network")
	}
	reply := a.Response()
	reply.Status, reply.RecordCount = 200, c.Rules().Behaviors().ExfilBudget.BlockRecords
	c.Observe(reply)
	blocked, allowed := c.Decide(t.Context(), moved), c.Decide(t.Context(), b)
	if blocked.Action != enforce.ActionBlock || blocked.Scope != enforce.ScopeCredential || blocked.TargetRef != a.CredentialRef || allowed.Action != enforce.ActionAllow {
		t.Fatal("D10 block not scoped to client")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := dispatch.Wait(ctx); err != nil {
		t.Fatal(err)
	}
	receipts := dispatch.Receipts()
	if len(receipts) == 0 || receipts[0].TargetRef != a.CredentialRef {
		t.Fatal("missing credential receipt")
	}
	meta, err := json.Marshal([]any{a, b, moved, reply, c.Snapshot(), receipts})
	if err != nil {
		t.Fatal(err)
	}
	if err := log.Reopen(); err != nil {
		t.Fatal(err)
	}
	audit, err := os.ReadFile(path)
	if err != nil || !bytes.Contains(audit, []byte(`"scope":"credential"`)) || !bytes.Contains(audit, []byte(a.CredentialRef)) {
		t.Fatal("missing credential audit record", err)
	}
	for _, data := range [][]byte{meta, audit} {
		if bytes.Contains(data, []byte(first)) || bytes.Contains(data, []byte(second)) {
			t.Fatal("raw credential exposed")
		}
	}
}
