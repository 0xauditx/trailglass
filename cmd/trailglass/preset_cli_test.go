package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/0xauditx/trailglass/internal/config"
	"github.com/0xauditx/trailglass/internal/review"
	"github.com/0xauditx/trailglass/internal/rules"
	embedded "github.com/0xauditx/trailglass/rules"
)

func TestAPIPresetShadowLearnReview(t *testing.T) {
	t.Chdir(t.TempDir())
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.WriteHeader(http.StatusOK)
		case "/api/customers", "/api/orders":
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, "[1,2,3]")
		default:
			http.NotFound(w, r)
		}
	}))
	defer origin.Close()
	const runtime = "trial/runtime.json"
	runCLI(t, 0, "init", "--preset", "api", "--route-templates", "/api/customers,/api/orders",
		"--budget-history-dir", "./trial/history", "--out", "./trial", "--upstream", origin.URL)
	r, _, err := runtimeFlags("shield", []string{"--runtime-config", runtime})
	if err != nil || r.Mode != "shadow" || r.BudgetHistoryDir != filepath.Join(filepath.Dir(r.RulesDir), "history") ||
		!slices.Equal(r.RouteTemplates, []string{"/api/customers", "/api/orders"}) {
		t.Fatal("incorrect shadow configuration", err)
	}
	checkMode(t, r.BudgetHistoryDir, os.ModeDir|0700)
	out, _ := runCLI(t, 0, "doctor", "--runtime-config", runtime)
	for _, want := range []string{"PASS  budget_history", "PASS  budget_posture", "block_scope=route", "api_warning=observe", "credential → fingerprint_net"} {
		if !strings.Contains(out, want) || strings.Contains(out, "WARN") {
			t.Fatal(out)
		}
	}

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestCLIEntryPoint$", "--", "shield",
		"--runtime-config", runtime, "--listen", "127.0.0.1:0", "--console-listen", "127.0.0.1:0")
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cmd.ProcessState == nil {
			cancel()
			cmd.Wait()
		}
	}()
	var proxy, console string
	scanner := bufio.NewScanner(stderr)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 2 {
			continue
		}
		switch fields[0] {
		case "Proxy":
			proxy = fields[1]
		case "Console":
			console = fields[1]
		}
		if proxy != "" && console != "" {
			break
		}
	}
	if scanner.Err() != nil || proxy == "" || console == "" {
		t.Fatal("Shield failed to start", scanner.Err())
	}
	client := directClient()
	defer client.CloseIdleConnections()
	for i, route := range r.RouteTemplates {
		for _, id := range []string{"one", "two", "three", "K"} {
			// K exceeds the original 500-record limit on customers. Only
			// the learned orders limit is below K's second request size.
			url := proxy + route
			if id == "K" {
				url += []string{"?limit=501", "?limit=20"}[i]
			}
			req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer synthetic-"+id)
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(resp.Body)
			if err = errors.Join(err, resp.Body.Close()); err != nil || resp.StatusCode != 200 || string(body) != "[1,2,3]" {
				t.Fatal("shadow delivery failed", resp.StatusCode, err)
			}
		}
	}
	candidate := t.TempDir()
	runCLI(t, 0, "learn", "--from-console", console, "--rules-dir", r.RulesDir, "--output", filepath.Join(candidate, "behaviors.json"))
	if err := cmd.Process.Signal(os.Interrupt); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	pack, err := rules.Load(candidate)
	if err != nil || len(pack.Behaviors().ExfilBudget.RouteOverrides) != 2 {
		t.Fatal("expected two learned routes", err)
	}
	args := []string{"policy", "review", "--history", "./trial/history", "--candidate-dir", candidate, "--require-complete", "--json"}
	out, _ = runCLI(t, 0, append(args, "--fail-on-new-denial")...)
	var report review.Report
	if err := json.Unmarshal([]byte(out), &report); err != nil || !report.Coverage.Complete || report.Coverage.Unmapped != 0 || report.Observed.Requests != 8 ||
		report.Observed.Records != 24 || report.Candidate == nil || report.Candidate.Allowed != 6 || len(report.Routes) != 2 ||
		report.NewlyDeniedIdentities != 0 || report.NewlyDeniedRouteIdentities != 1 ||
		report.Routes[0].RouteTemplate != "/api/orders" || report.Routes[0].NewlyDeniedIdentities != 1 {
		t.Fatal(report, err)
	}
	gated, _ := runCLI(t, 3, append(args, "--fail-on-new-route-denial")...)
	if gated != out {
		t.Fatal("route gate changed the report")
	}
}

func embeddedPolicy(t *testing.T) map[string]any {
	t.Helper()
	raw, err := embedded.Builtin.ReadFile("behaviors.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

func TestInitAPIPreset(t *testing.T) {
	for _, tc := range []struct {
		name         string
		args         []string
		mode, cookie string
		headers      []string
	}{
		{"legacy", nil, "shadow", "sid", nil},
		{"api", []string{"--preset", "api"}, "shadow", "", []string{"Authorization", "X-API-Key"}},
		{"preset first", []string{"--preset=api", "--mode=challenge", "--session-cookie=sid", "--credential-headers=X-Key"}, "challenge", "sid", []string{"X-Key"}},
		{"preset last", []string{"--mode=enforce", "--credential-headers=X-Key,X-Second", "--session-cookie=login", "--preset=api"}, "enforce", "login", []string{"X-Key", "X-Second"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := initCommand(append([]string{"--out", dir, "--upstream", "http://127.0.0.1:9000"}, tc.args...)); err != nil {
				t.Fatal(err)
			}
			r, _, err := runtimeFlags("shield", []string{"--runtime-config", filepath.Join(dir, "runtime.json")})
			if err != nil || r.Mode != tc.mode || r.SessionCookie != tc.cookie || !slices.Equal(r.CredentialHeaders, tc.headers) ||
				r.EnableSimulatedWrites || r.EnableApply || r.NetworkRemediation || r.RemediateConfig != "" {
				t.Fatalf("unexpected runtime settings: mode=%q cookie=%q headers=%v err=%v", r.Mode, r.SessionCookie, r.CredentialHeaders, err)
			}
			snap, err := rules.Compile(os.DirFS(r.RulesDir))
			if err != nil {
				t.Fatal(err)
			}
			got := snap.DetectorRules().ExfilBudget
			if tc.args == nil {
				builtin, err := rules.Load("")
				if err != nil || builtin.Hash() != snap.Hash() || got.BlockScope != "identity" || got.APIWarning != "pow" {
					t.Fatal("legacy rule bytes or defaults changed", err)
				}
				return
			}
			if got.BlockScope != "route" || got.APIWarning != "observe" {
				t.Fatal("unexpected API budget policy")
			}
			want := embeddedPolicy(t)
			budget := want["d10_exfil_budget"].(map[string]any)
			budget["block_scope"], budget["api_warning"] = "route", "observe"
			raw, err := os.ReadFile(filepath.Join(r.RulesDir, "behaviors.json"))
			if err != nil {
				t.Fatal(err)
			}
			var doc map[string]any
			if err := json.Unmarshal(raw, &doc); err != nil || !reflect.DeepEqual(doc, want) {
				t.Fatal("API preset changed unrelated fields or durations", err)
			}
		})
	}
	dir := filepath.Join(t.TempDir(), "invalid")
	args := []string{"init", "--out", dir, "--upstream=http://127.0.0.1:9000", "--preset=foo"}
	if !errors.Is(run(args), invalid) {
		t.Fatal("unknown preset accepted")
	}
	runCLI(t, 2, args...)
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("invalid preset created output", err)
	}
}

func writeAPIPolicy(t *testing.T, dir string) {
	t.Helper()
	doc := embeddedPolicy(t)
	b := doc["d10_exfil_budget"].(map[string]any)
	b["block_scope"], b["api_warning"] = "route", "observe"
	b["challenge_bytes"], b["block_bytes"] = 1024, 2048
	b["route_overrides"] = []rules.RouteOverride{
		{PathPrefix: "/teams/", Limits: rules.Limits{ChallengeRecords: 10, BlockRecords: 20, ChallengePages: 2, BlockPages: 4}},
		{PathPrefix: "/teams/{team}/exports", Limits: rules.Limits{ChallengeRecords: 12, BlockRecords: 24, ChallengePages: 3, BlockPages: 6}},
		{PathPrefix: "/teams/{team}", Limits: rules.Limits{ChallengeRecords: 11, BlockRecords: 22, ChallengePages: 2, BlockPages: 5}},
	}
	if err := writeJSON(filepath.Join(dir, "behaviors.json"), doc); err != nil {
		t.Fatal(err)
	}
}

func TestRulesRuntimeConfig(t *testing.T) {
	// A queued connection would reveal even an attempted Redis probe.
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	r := config.DefaultRuntime()
	r.RulesDir = t.TempDir()
	writeAPIPolicy(t, r.RulesDir)
	r.StateDir = filepath.Join(t.TempDir(), "state")
	r.StoreURL = "redis://" + listener.Addr().String()
	r.RouteTemplates = []string{"/teams/{team}/exports/{slug}"}
	r.GraphQLPaths, r.MCPPaths = []string{"/query"}, []string{"/tools"}
	r.DecoyPaths = []string{"/sample"}
	r.EnableSimulatedWrites = true
	r.SessionCookie, r.SessionHeader = "login", "X-Session"
	r.TrustedProxies = []string{"127.0.0.1/32"}
	r.CredentialHeaders = []string{"Authorization", "X-Key"}
	file := filepath.Join(t.TempDir(), "runtime.json")
	if err := writeJSON(file, r); err != nil {
		t.Fatal(err)
	}
	execute := func(args ...string) string {
		t.Helper()
		var buf bytes.Buffer
		if err := rulesCommand(append([]string{"test"}, args...), &buf); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(buf.String(), "private") {
			t.Fatal("request value appeared in output")
		}
		return buf.String()
	}
	check := func(raw string, parts ...string) {
		t.Helper()
		for _, part := range parts {
			if !strings.Contains(raw, part) {
				t.Errorf("missing %q in %s", part, raw)
			}
		}
	}
	configured := func(args ...string) string {
		t.Helper()
		return execute(append([]string{"--runtime-config", file, "--json"}, args...)...)
	}
	raw := configured("--path", "/teams/private/exports/weekly?after=private", "--header", "Cookie: sid=private", "--header", "X-Key: private")
	check(raw, `"matched_prefix":"/teams/{team}/exports"`, `"block_scope":"route"`, `"api_warning":"observe"`, `"identity_scope":"credential"`, `"predicted_exhaustion_status":429`)
	var report struct {
		Limits rules.Limits `json:"d10_limits"`
	}
	if err := json.Unmarshal([]byte(raw), &report); err != nil || report.Limits.BlockRecords != 24 || report.Limits.BlockPages != 6 {
		t.Fatal("wrong longest-prefix limits", err)
	}
	for _, header := range []string{"Cookie: login=private", "X-Session: private"} {
		check(configured("--header", header, "--header", "Authorization: Bearer private"), `"identity_scope":"session"`)
	}
	check(configured("--header", "Authorization: Bearer"), `"identity_scope":"fingerprint_net"`, `"matched_prefix":""`)
	check(execute("--runtime-config", file, "--header", "Authorization: Bearer private"), "identity_scope=credential", "predicted_exhaustion_status=429")
	check(configured("--path", "/query?query=%7B__schema%7Btypes%7Bname%7D%7D%7D"), `"introspection":true`)
	check(configured("--method", "POST", "--path", "/tools", "--header", "Content-Type: application/json", "--body", `{"jsonrpc":"2.0","method":"tools/list","id":1}`), `"detected":true`, `"enum_calls":1`)
	check(configured("--path", "/sample"), `"decoy":true`)
	check(configured("--path", "/.env"), `"decoy":false`)
	check(configured("--method", "POST"), `"simulated_write":true`)
	for _, args := range [][]string{
		{"--runtime-config", file, "--rules-dir=", "--enable-simulated-writes=false"},
		{"--rules-dir=", "--enable-simulated-writes=false", "--runtime-config", file},
	} {
		check(execute(append(args, "--method", "POST", "--json")...), `"block_scope":"identity"`, `"api_warning":"pow"`, `"predicted_exhaustion_status":403`, `"simulated_write":false`)
	}
	legacy := execute("--json")
	for _, key := range []string{"matched_prefix", "block_scope", "api_warning", "identity_scope", "predicted_exhaustion_status"} {
		if strings.Contains(legacy, key) {
			t.Errorf("legacy output includes %s", key)
		}
	}
	if !errors.Is(rulesCommand([]string{"list", "--runtime-config", file}, io.Discard), invalid) {
		t.Fatal("rules list accepted runtime config")
	}
	if _, err := os.Stat(r.StateDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("offline test touched state", err)
	}
	if err := listener.SetDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if conn, err := listener.Accept(); err == nil {
		conn.Close()
		t.Fatal("offline test contacted Redis")
	} else if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal(err)
	}
}

func TestLearnPolicyFooter(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := os.Mkdir("base", 0700); err != nil {
		t.Fatal(err)
	}
	writeAPIPolicy(t, "base")
	const profile = `{"routes":[
		{"route_template":"/items","samples":3,"max_records":10,"complete_responses":4,"truncated_responses":1},
		{"route_template":"/small","samples":1,"max_records":10},
		{"route_template":"/partial","samples":3,"max_records":20,"complete_responses":3,"truncated_responses":1}
	]}`
	if err := os.WriteFile("profile.json", []byte(profile), 0600); err != nil {
		t.Fatal(err)
	}
	out, diag := runCLI(t, 0, "learn", "--from-file", "profile.json", "--rules-dir", "base")
	var doc rules.Behaviors
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatal(err)
	}
	b := doc.ExfilBudget
	if b.BlockScope != "route" || b.APIWarning != "observe" || len(b.RouteOverrides) != 4 ||
		b.RouteOverrides[3].ChallengeBytes != 1024 || b.RouteOverrides[3].BlockBytes != 2048 {
		t.Fatal("learn changed byte limits or export policy")
	}
	const footer = `
Routes       1 calibrated, 2 skipped
Quality: 1 high-truncation, 0 high-skipping
Bytes        preserved (wire-volume policy unchanged)
Block scope  route (unchanged)
API warning  observe (unchanged)
Base rules   --rules-dir "base"
`
	if !strings.HasSuffix(diag, footer) {
		t.Fatalf("unexpected footer: %s", diag)
	}
	out, diag = runCLI(t, 0, "learn", "--from-file", "profile.json", "--allow-truncated")
	if !json.Valid([]byte(out)) || !strings.Contains(diag, "2 calibrated, 1 skipped\nQuality: 1 high-truncation, 0 high-skipping") ||
		!strings.Contains(diag, "identity (unchanged)") || !strings.Contains(diag, "pow (unchanged)") || !strings.Contains(diag, "embedded defaults") {
		t.Fatalf("unexpected defaults or truncation counts: %s", diag)
	}
}

func TestLearnNoCalibration(t *testing.T) {
	t.Chdir(t.TempDir())
	const profile = `{"routes":[{"route_template":"/small","samples":1,"max_records":1},{"route_template":"/empty","samples":5}]}`
	if err := os.WriteFile("profile.json", []byte(profile), 0600); err != nil {
		t.Fatal(err)
	}
	out, diag := runCLI(t, 0, "learn", "--from-file", "profile.json", "--min-samples", "4")
	if !json.Valid([]byte(out)) || !strings.Contains(diag, "skipped, 1/4 samples") || !strings.Contains(diag, "skipped, no records") ||
		!strings.Contains(diag, "No routes calibrated. Base thresholds unchanged.") || !strings.Contains(diag, "4 window samples") {
		t.Fatal(diag)
	}
}
