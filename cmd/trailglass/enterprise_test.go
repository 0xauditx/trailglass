package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/0xauditx/trailglass/internal/config"
	"github.com/0xauditx/trailglass/internal/console"
	"github.com/0xauditx/trailglass/internal/live"
	"github.com/0xauditx/trailglass/internal/rules"
	"github.com/0xauditx/trailglass/internal/store"
	embedded "github.com/0xauditx/trailglass/rules"
)

func checkMode(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil || info.Mode() != mode {
		t.Fatalf("expected mode %v for %s", mode, filepath.Base(path))
	}
}

func TestEnterpriseInitAndDoctor(t *testing.T) {
	var collision atomic.Bool
	var reads, writes atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case "HEAD":
			if r.URL.Path == "/base" {
				w.WriteHeader(200)
				return
			}
			reads.Add(1)
			if collision.Load() && r.URL.Path == "/base/.env" {
				w.Header().Set("Location", "/base/redirect")
				w.WriteHeader(302)
				return
			}
		case "OPTIONS":
			writes.Add(1)
		default:
			t.Error("unexpected upstream method", r.Method)
		}
		w.WriteHeader(404)
	}))
	defer origin.Close()
	dir := filepath.Join(t.TempDir(), "new unit")
	args := []string{"init", "--out", dir, "--upstream", origin.URL + "/base", "--enable-simulated-writes", "--trusted-proxies", "127.0.0.1/32, ::1/128"}
	if err := run(args); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "runtime.json")
	checkMode(t, path, 0644)
	r, _, err := runtimeFlags("shield", []string{"--runtime-config", path})
	if err != nil || r.Tenant != "production" || r.Mode != "shadow" || r.SessionCookie != "sid" || !r.EnableSimulatedWrites || len(r.TrustedProxies) != 2 || !r.NormalizeAcceptEncoding || r.ConsoleListen != "127.0.0.1:8787" || r.Listen != "127.0.0.1:8080" {
		t.Fatal("runtime defaults or flags", err)
	}
	off, _, err := runtimeFlags("shield", []string{"--runtime-config", path, "--normalize-accept-encoding=false"})
	if err != nil || off.NormalizeAcceptEncoding {
		t.Fatal("explicit flag ignored")
	}
	checkMode(t, r.StateDir, os.ModeDir|0700)
	checkMode(t, r.RulesDir, os.ModeDir|0755)
	keys := filepath.Join(r.StateDir, "keys.json")
	checkMode(t, keys, 0600)
	first, err := store.LoadOrCreateKeys(keys)
	if err != nil {
		t.Fatal(err)
	}
	if !errors.Is(run(args), invalid) {
		t.Fatal("init accepted nonempty directory")
	}
	second, err := store.LoadOrCreateKeys(keys)
	if err != nil || !bytes.Equal(first.PoWKey, second.PoWKey) {
		t.Fatal("init replaced keys")
	}
	for _, name := range packNames {
		raw, err := os.ReadFile(filepath.Join(r.RulesDir, name))
		builtin, e := embedded.Builtin.ReadFile(name)
		if err != nil || e != nil || !bytes.Equal(raw, builtin) {
			t.Fatal(name)
		}
	}
	if _, err := rules.Compile(os.DirFS(r.RulesDir)); err != nil {
		t.Fatal(err)
	}
	doctor := []string{"doctor", "--runtime-config", path}
	if err := run(doctor); err != nil || reads.Load() != 5 || writes.Load() != 2 {
		t.Fatal("preflight", err, reads.Load(), writes.Load())
	}
	collision.Store(true)
	if err := run(append(doctor, "--json")); !errors.Is(err, assertion) || reads.Load() != 10 || writes.Load() != 4 {
		t.Fatal("missed collision or followed redirect", err)
	}
	if err := run(append(doctor, "--probe-upstream=false")); err != nil || reads.Load() != 10 || writes.Load() != 4 {
		t.Fatal("probe opt-out", err)
	}
	if err := os.Chmod(keys, 0644); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(run(append(doctor, "--probe-upstream=false")), assertion) {
		t.Fatal("unsafe keys accepted")
	}
	if err := os.Rename(keys, keys+".saved"); err != nil {
		t.Fatal(err)
	}
	if checkState(r).Status != fail {
		t.Fatal("missing keys accepted")
	}
	if _, err := os.Stat(keys); !os.IsNotExist(err) {
		t.Fatal("doctor created missing keys")
	}
	if err := os.Chmod(keys+".saved", 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(keys+".saved", keys); err != nil {
		t.Fatal(err)
	}
	if checkState(r).Status != fail {
		t.Fatal("symlink keys accepted")
	}
}

func TestEnterpriseInitValidationAndStore(t *testing.T) {
	for _, extra := range [][]string{
		{"--upstream", "file:///invalid"}, {"--upstream", "https://user@example.test"},
		{"--mode", "auto"}, {"--console-listen", "0.0.0.0:8080"}, {"--trusted-proxies", "bad"},
		{"--store-url", "redis://example.test"}, {"--listen", "bad"}, {"--session-cookie", "not valid"},
	} {
		dir := t.TempDir()
		if !errors.Is(run(append([]string{"init", "--out", dir, "--upstream", "https://example.test"}, extra...)), invalid) {
			t.Fatal(extra[0])
		}
		if files, err := os.ReadDir(dir); err != nil || len(files) > 0 {
			t.Fatal("invalid input left partial files")
		}
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	if err = ln.Close(); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err = run([]string{"init", "--out", dir, "--upstream", "https://example.test", "--store-url", "redis://:" + rand.Text() + "@" + addr + "/1"}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "runtime.json")
	checkMode(t, path, 0600)
	if !errors.Is(run([]string{"doctor", "--runtime-config", path, "--probe-upstream=false", "--json"}), assertion) {
		t.Fatal("unreachable Redis accepted")
	}
	for _, c := range preflight(path, false) {
		if (c.Status == fail) != (c.Name == "store_connectivity") {
			t.Fatal(c)
		}
	}
}

func TestDoctorWarningsAndInvalidConfigs(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "runtime.json")
	r := config.DefaultRuntime()
	r.Mode = "enforce"
	r.NetworkRemediation = true
	save := func() {
		t.Helper()
		b, err := json.Marshal(r)
		if err != nil || os.WriteFile(path, b, 0600) != nil {
			t.Fatal("write runtime")
		}
	}
	save()
	checks := preflight(path, false)
	if len(checks) < 3 || checks[2].Status != warn || checks[len(checks)-1].Status != warn || run([]string{"doctor", "--runtime-config", path}) != nil {
		t.Fatal(checks)
	}
	r.EngineConfig = filepath.Join(dir, "missing")
	save()
	if preflight(path, false)[0].Status != fail {
		t.Fatal("missing engine file")
	}
	r.EngineConfig = ""
	r.RemediateConfig = filepath.Join(dir, "missing")
	save()
	if preflight(path, false)[0].Status != fail {
		t.Fatal("missing remediation file")
	}
	r.RemediateConfig = ""
	r.RulesDir = dir
	save()
	if preflight(path, false)[1].Status != fail {
		t.Fatal("invalid rule directory")
	}
}

func TestDoctorTLS(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	keyfile, certfile := filepath.Join(dir, "key"), filepath.Join(dir, "cert")
	if err = os.WriteFile(keyfile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		days int
		want string
	}{{-1, fail}, {7, warn}, {30, pass}} {
		leaf := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: time.Now().Add(time.Duration(tc.days) * 24 * time.Hour)}
		cert, err := x509.CreateCertificate(rand.Reader, leaf, leaf, pub, key)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(certfile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert}), 0600); err != nil {
			t.Fatal(err)
		}
		if got := checkTLS(certfile, keyfile); got.Status != tc.want {
			t.Fatal(got)
		}
	}
	if checkTLS(certfile, "").Status != fail {
		t.Fatal("missing private key accepted")
	}
}

func TestLearnLiveAndOffline(t *testing.T) {
	c, err := live.New(live.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for i := 1; i <= 3; i++ {
		for j := 1; j <= 5; j++ {
			r := live.RequestFacts{Tenant: "test", SessionRef: fmt.Sprint(i), RouteTemplate: "/api/customers/{id}", RawPath: "/api/customers/private", PaginationStep: fmt.Sprint(j)}.Response()
			r.Status, r.RecordCount = 200, i*7
			c.Observe(r)
		}
	}
	c.Observe(live.ResponseFacts{Tenant: "test", SessionRef: "small", RouteTemplate: "/small", Status: 200, RecordCount: 99})
	ui, err := console.NewLive("127.0.0.1:0", c, console.LiveOptions{Tenant: "test", Demo: true})
	if err != nil {
		t.Fatal(err)
	}
	defer ui.Close()
	server := httptest.NewServer(ui.HTTP.Handler)
	defer server.Close()
	dir := t.TempDir()
	file := filepath.Join(dir, "profile.json")
	if err = writeJSON(file, c.Profile()); err != nil {
		t.Fatal(err)
	}
	base := t.TempDir()
	raw, err := embedded.Builtin.ReadFile("behaviors.json")
	if err != nil {
		t.Fatal(err)
	}
	raw = bytes.Replace(raw, []byte(`"d10_exfil_budget": {`), []byte(`"d10_exfil_budget": {"block_scope":"route","api_warning":"observe",`), 1)
	raw = bytes.Replace(raw, []byte(`"route_overrides": []`), []byte(`"route_overrides": [
	{"path_prefix":"/existing","challenge_pages":4,"block_pages":9,"challenge_records":20,"block_records":60},
	{"path_prefix":"/api/customers/{id}","challenge_pages":2,"block_pages":3,"challenge_records":5,"block_records":10}]`), 1)
	raw = bytes.Replace(raw, []byte(`"window": "5m"`), []byte(`"window": "8m"`), 1)
	if err = os.WriteFile(filepath.Join(base, "behaviors.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	for _, src := range [][]string{{"--from-console", server.URL}, {"--from-file", file}} {
		out := t.TempDir()
		path := filepath.Join(out, "behaviors.json")
		if err = run(append([]string{"learn", "--output", path, "--rules-dir", base}, src...)); err != nil {
			t.Fatal(err)
		}
		checkMode(t, path, 0600)
		snap, err := rules.Load(out)
		if err != nil {
			t.Fatal(err)
		}
		b := snap.Behaviors()
		if b.ExfilBudget.BlockScope != "route" || b.ExfilBudget.APIWarning != "observe" {
			t.Fatal("learn lost D10 export policy")
		}
		o := b.ExfilBudget.RouteOverrides
		if time.Duration(b.MultiToolchain.Window) != 8*time.Minute || len(o) != 2 || o[0].PathPrefix != "/existing" || o[0].BlockRecords != 60 ||
			o[1].PathPrefix != "/api/customers/{id}" || o[1].Limits != (rules.Limits{ChallengeRecords: 158, BlockRecords: 210, ChallengePages: 8, BlockPages: 10}) {
			t.Fatal(o)
		}
	}
}

func TestLearnRejectsUnsafeInputBeforeOutput(t *testing.T) {
	path := filepath.Join(t.TempDir(), "behaviors.json")
	file := filepath.Join(t.TempDir(), "profile.json")
	if err := os.WriteFile(file, []byte(`{"routes":[{"route_template":"/api/items","samples":3,"max_records":900000000}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"--from-file", file}, {"--from-file", file, "--headroom", "NaN"}, {"--from-file", file, "--headroom", "1.1"},
		{"--from-file", file, "--headroom", "11"}, {"--from-file", file, "--min-samples", "0"},
		{"--from-console", "http://192.0.2.1:8787"}, {"--from-console", "http://localhost:8787"},
		{"--from-console", "http://user@127.0.0.1:8787"}, {"--from-console", "http://127.0.0.1:8787", "--from-file", file},
	} {
		if err := run(append([]string{"learn", "--output", path}, args...)); !errors.Is(err, invalid) {
			t.Fatal("expected invalid input", err)
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatal("output created before validation")
		}
	}
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "other") {
			t.Error("followed redirect")
		}
		http.Redirect(w, r, "/other", 302)
	}))
	defer redirect.Close()
	if _, err := consoleProfile(redirect.URL); err == nil {
		t.Fatal("redirect accepted")
	}
}

func TestLearnPublishesOverInitializedRules(t *testing.T) {
	dir := t.TempDir()
	if err := run([]string{"init", "--out", dir, "--upstream", "https://example.test"}); err != nil {
		t.Fatal(err)
	}
	base := filepath.Join(dir, "rules")
	dest := filepath.Join(base, "behaviors.json")
	file := filepath.Join(dir, "profile.json")
	args := []string{"learn", "--from-file", file, "--rules-dir", base, "--output", dest, "--min-samples", "1", "--headroom", "1.2"}
	if err := os.WriteFile(file, []byte(`{"routes":[{"route_template":"/items","samples":1,"p99_records":11,"max_records":13}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := run(args); err != nil {
		t.Fatal(err)
	}
	checkMode(t, dest, 0600)
	pack, err := rules.Load(base)
	if err != nil {
		t.Fatal(err)
	}
	o := pack.Behaviors().ExfilBudget.RouteOverrides
	if len(o) != 1 || o[0].ChallengeRecords != 13 || o[0].BlockRecords != 16 || o[0].ChallengePages != 5 || o[0].BlockPages != 6 {
		t.Fatal(o)
	}
	if err = os.WriteFile(file, []byte(`{"routes":[{"route_template":"/invalid?path","samples":3,"max_records":8}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(run(args), invalid) {
		t.Fatal("unsafe route accepted")
	}
	after, err := rules.Load(base)
	if err != nil || after.Hash() != pack.Hash() {
		t.Fatal("previous rules changed after invalid learn")
	}
}

func TestRulesCLI(t *testing.T) {
	dir := t.TempDir()
	b, err := embedded.Builtin.ReadFile("behaviors.json")
	if err != nil {
		t.Fatal(err)
	}
	b = bytes.Replace(b, []byte(`"route_overrides": []`), []byte(`"route_overrides": [
 {"path_prefix":"/api/items/{id}","challenge_pages":4,"block_pages":9,"challenge_records":20,"block_records":60},
 {"path_prefix":"/api/","challenge_pages":2,"block_pages":3,"challenge_records":5,"block_records":10}]`), 1)
	if err := os.WriteFile(filepath.Join(dir, "behaviors.json"), b, 0600); err != nil {
		t.Fatal(err)
	}
	pack, err := rules.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	execute := func(args ...string) string {
		t.Helper()
		var buf bytes.Buffer
		if err := rulesCommand(append(args, "--rules-dir", dir), &buf); err != nil {
			t.Fatal(err)
		}
		return buf.String()
	}
	list := execute("list")
	for _, s := range []string{pack.Version(), pack.Hash(), "D08", "D09", "D10", "proxy_mitm_go", "/api/items/{id}", "token_created"} {
		if !strings.Contains(list, s) {
			t.Fatal("missing list field", s)
		}
	}
	var report struct {
		SHA256    string
		Counts    map[string]int
		Behaviors rules.Behaviors
		Decoys    []rules.Decoy
	}
	if err := json.Unmarshal([]byte(execute("list", "--json")), &report); err != nil || report.SHA256 != pack.Hash() || report.Counts["profiles"] != len(pack.Profiles()) || report.Counts["behaviors"] != 3 || len(report.Decoys) != report.Counts["decoys"] || report.Behaviors.PathSweep != pack.Behaviors().PathSweep {
		t.Fatal("list JSON", err)
	}
	text := execute("test", "--method", "POST", "--path", "/api/v1/internal/tokens", "--ua", "Mozilla/5.0 Chrome/131", "--ja4", "t13d1516h2_8daaf6152771_ab7e3b40a677", "--enable-simulated-writes")
	for _, s := range []string{"proxy_mitm_go", "browser_chrome", "contradiction=true", "simulated_write=true", "token_created", "block=10 records"} {
		if !strings.Contains(text, s) {
			t.Fatal("missing test field", s)
		}
	}
	raw := execute("test", "--path", "/api/items/123?private=value", "--header", "MCP-Client-Name: Artex", "--header", "X-MCP-Client: artex", "--header", "Cookie: private", "--json")
	var result struct {
		Profiles []string     `json:"matched_profiles"`
		Family   string       `json:"tool_family"`
		Limits   rules.Limits `json:"d10_limits"`
	}
	if err := json.Unmarshal([]byte(raw), &result); err != nil || strings.Join(result.Profiles, ",") != "artex_client,artex_hint" || result.Family != "agent_mcp" || result.Limits != pack.Behaviors().ExfilBudget.RouteOverrides[0].Limits || strings.Contains(raw, "private") {
		t.Fatal("bad rule projection", err)
	}
	if !strings.Contains(execute("test", "--method", "POST", "--json"), `"decoy":false`) || !strings.Contains(execute("test", "--path", "/.env", "--json"), `"decoy":true`) {
		t.Fatal("decoy opt-in")
	}
	for _, args := range [][]string{{"rules"}, {"rules", "bad"}, {"rules", "list", "--method", "GET"}, {"rules", "test", "--path", "https://example.test"}, {"rules", "test", "--header", "Bad Name: v"}, {"rules", "test", "--header", "Accept: v\r\nOther: x"}, {"rules", "test", "--ja4", "invalid"}} {
		if !errors.Is(run(args), invalid) {
			t.Fatal("invalid rule arguments accepted")
		}
	}
}

func TestAuditLogConfigAndRedisACL(t *testing.T) {
	dir := t.TempDir()
	if err := run([]string{"init", "--out", dir, "--upstream", "https://example.test", "--audit-log", "-", "--store-url", "rediss://reader:" + rand.Text() + "@example.test:6379/1"}); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "runtime.json")
	checkMode(t, file, 0600)
	r, _, err := runtimeFlags("shield", []string{"--runtime-config", file})
	if err != nil || r.AuditLog != "-" {
		t.Fatal("audit_log configuration", err)
	}
	r, _, err = runtimeFlags("authorize", []string{"--runtime-config", file, "--audit-log", "audit.jsonl"})
	if err != nil || r.AuditLog != "audit.jsonl" {
		t.Fatal("audit flag override", err)
	}
	for _, userinfo := range []string{"reader", "reader:", ":"} {
		if !errors.Is(run([]string{"init", "--out", t.TempDir(), "--upstream", "https://example.test", "--store-url", "redis://" + userinfo + "@example.test:6379"}), invalid) {
			t.Fatal("empty Redis password accepted")
		}
	}
}

func BenchmarkRulesTest(b *testing.B) {
	args := []string{"test", "--ua", "Mozilla/5.0 Chrome/131", "--ja4", "t13d1516h2_8daaf6152771_ab7e3b40a677", "--method", "POST", "--path", "/api/v1/internal/tokens", "--enable-simulated-writes"}
	for b.Loop() {
		if err := rulesCommand(args, io.Discard); err != nil {
			b.Fatal(err)
		}
	}
}

func TestLearnPreservesCustomPolicy(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/live/profile" {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, `{"routes":[{"route_template":"/items","samples":4,"p99_records":20,"max_records":24}]}`)
	}))
	defer server.Close()

	dir := t.TempDir()
	path := filepath.Join(dir, "behaviors.json")
	raw, err := embedded.Builtin.ReadFile("behaviors.json")
	if err != nil {
		t.Fatal(err)
	}
	var policy map[string]any
	if err := json.Unmarshal(raw, &policy); err != nil {
		t.Fatal(err)
	}
	policy["exemptions"] = []any{map[string]any{
		"id": "daily_import", "methods": []string{"GET"}, "paths": []string{"/imports/*"},
		"detectors": []string{"D08", "D10"}, "reason": "Scheduled imports",
	}}
	policy["d08_path_sweep"].(map[string]any)["challenge_paths"] = 19
	policy["d09_multi_toolchain"].(map[string]any)["min_distinct_families"] = 7
	guard := policy["d11_mcp_guard"].(map[string]any)
	guard["max_batch_size"], guard["blocked_tools"] = 3, []string{"export_all"}
	budget := policy["d10_exfil_budget"].(map[string]any)
	budget["collection_keys"] = []string{"entries", "reports"}
	budget["challenge_bytes"], budget["block_bytes"] = 1024, 2048
	if err := writeJSON(path, policy); err != nil {
		t.Fatal(err)
	}
	_, diag := runCLI(t, 0, "learn", "--rules-dir", dir, "--from-console", server.URL, "--output", path)
	if strings.Contains(diag, "warning: --rules-dir") {
		t.Fatal("unexpected warning with explicit base")
	}
	budget["route_overrides"] = []rules.RouteOverride{{PathPrefix: "/items", Limits: rules.Limits{
		ChallengeRecords: 30, BlockRecords: 48, ChallengePages: 5, BlockPages: 6, ChallengeBytes: 1024, BlockBytes: 2048,
	}}}
	want, err := json.Marshal(policy)
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, got); err != nil || !bytes.Equal(compact.Bytes(), want) {
		t.Fatalf("expected only calibrated overrides to change, got %s", got)
	}
}

func TestLearnDefaultPolicyWarning(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "profile.json")
	if err := os.WriteFile(file, []byte(`{"routes":[]}`), 0600); err != nil {
		t.Fatal(err)
	}
	existing := filepath.Join(dir, "existing.json")
	if err := os.WriteFile(existing, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		dest string
		warn bool
	}{
		{existing, true}, {filepath.Join(dir, "behaviors.json"), true},
		{filepath.Join(dir, "preview.json"), false}, {"-", false},
	} {
		out, diag := runCLI(t, 0, "learn", "--from-file", file, "--output", tc.dest)
		if strings.Contains(diag, "warning: --rules-dir not set") != tc.warn ||
			tc.warn && (!strings.Contains(diag, "embedded defaults") || !strings.Contains(diag, "--rules-dir DIR")) {
			t.Errorf("%s: unexpected warning output %q", filepath.Base(tc.dest), diag)
		}
		if tc.dest == "-" && !json.Valid([]byte(out)) || tc.dest != "-" && out != "" {
			t.Errorf("%s: unexpected stdout", filepath.Base(tc.dest))
		}
	}
}
