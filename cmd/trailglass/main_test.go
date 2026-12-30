package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/0xauditx/trailglass/internal/engine"
	"github.com/0xauditx/trailglass/internal/event"
	"github.com/0xauditx/trailglass/internal/policy"
	"github.com/0xauditx/trailglass/internal/rules"
)

func TestCommands(t *testing.T) {
	dir := t.TempDir()
	for _, args := range [][]string{{}, {"version", "extra"}, {"bench", "--profile", "other"}, {"ingest", "--input", "-", "--follow"}, {"replay", "--input", "-", "--export-format", "other"}, {"serve", "--listen", "0.0.0.0:8787"}, {"marker", "verify"}} {
		if !errors.Is(run(args), invalid) {
			t.Fatal(args)
		}
	}
	if err := run([]string{"demo", "--no-serve"}); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"bench", "--sessions", "50", "--output", dir + "/stats"}); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"marker", "mint", "--generate-keys", "--key-file", dir + "/keys"}); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(dir + "/keys")
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("key permissions")
	}
	if err = run([]string{"marker", "verify", "--key-file", dir + "/keys", "--input", dir + "/stats", "--tenant", "t", "--purpose", "p"}); !errors.Is(err, assertion) {
		t.Fatal(err)
	}
}

func TestReplayAndIngest(t *testing.T) {
	dir := t.TempDir()
	cfg := dir + "/cfg"
	src := dir + "/input"
	if err := os.WriteFile(cfg, []byte(`{"max_audit_records":1}`), 0600); err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	for _, id := range []string{"b", "a", "a"} {
		at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
		v := event.Event{SchemaVersion: "1.0", EventID: id, SessionRef: id, EventTime: at, ObservedAt: at, Kind: event.Violation, PolicyRef: "p", Source: "local", TrustLevel: "verified", TenantRef: "t"}
		if err := enc.Encode(v); err != nil {
			t.Fatal(err)
		}
	}
	b.WriteString("{}\n")
	if err := os.WriteFile(src, b.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"replay", "ingest"} {
		dest := dir + "/" + mode
		args := []string{mode, "--input", src, "--config", cfg, "--output", dest}
		if mode == "replay" {
			args = append(args, "--report", dir+"/report", "--export-out", dir+"/export", "--export-format", "nginx")
		}
		if err := run(args); err != nil {
			t.Fatal(err)
		}
		findings, err := os.ReadFile(dest)
		if err != nil {
			t.Fatal(err)
		}
		lines := bytes.Split(bytes.TrimSpace(findings), []byte{'\n'})
		var first engine.Finding
		if len(lines) != 2 || json.Unmarshal(lines[0], &first) != nil || (first.SessionRef == "a") != (mode == "replay") {
			t.Fatal("ordering or eviction")
		}
	}
	reports, err := os.ReadFile(dir + "/report")
	if err != nil {
		t.Fatal(err)
	}
	var r []policy.SimulationReport
	if json.Unmarshal(reports, &r) != nil || r[2].UnknownAffected != 2 {
		t.Fatal("report")
	}
	out, err := os.ReadFile(dir + "/export")
	if err != nil || strings.Count(string(out), "# dry-run review only") != 2 {
		t.Fatal("export")
	}
	if err := run([]string{"ingest", "--input", src, "--strict", "--output", dir + "/strict"}); !errors.Is(err, invalid) {
		t.Fatal(err)
	}
}

// Run the real entry point in a child so os.Exit and both streams are tested.
func TestCLIEntryPoint(t *testing.T) {
	if len(os.Args) < 3 || os.Args[1] != "-test.run=^TestCLIEntryPoint$" || os.Args[2] != "--" {
		return
	}
	os.Args = append([]string{os.Args[0]}, os.Args[3:]...)
	main()
	os.Exit(0)
}

func runCLI(t *testing.T, wantCode int, args ...string) (string, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], append([]string{"-test.run=^TestCLIEntryPoint$", "--"}, args...)...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != wantCode || (wantCode == 0 && err != nil) {
		t.Fatalf("want exit %d, got %v, stderr %q", wantCode, err, stderr.String())
	}
	return stdout.String(), stderr.String()
}

func TestGroupedHelp(t *testing.T) {
	for _, arg := range []string{"--help", "-h"} {
		out, diag := runCLI(t, 0, arg)
		if diag != "" {
			t.Errorf("%s wrote to stderr: %q", arg, diag)
		}
		for _, part := range []string{
			"trailglass — Response-aware HTTP API & MCP exfiltration budget controller",
			"Inline Protection & Operations", "shield", "authorize", "init", "doctor", "rules list|test", "learn", "remediate",
			"Verification & Diagnostics", "demo", "eval", "bench", "version",
			"Offline Log Replay", "ingest", "replay", "serve", "marker mint|verify",
			"Quick start", "trailglass shield --upstream http://127.0.0.1:9000", "--mode shadow", "--credential-headers default", "--console-listen 127.0.0.1:8787",
			"trailglass demo --live", "trailglass init ", "--credential-headers default", "trailglass doctor ",
			`Run "trailglass <command> --help" for command flags.`,
		} {
			var found bool
			_, out, found = strings.Cut(out, part)
			if !found {
				t.Fatalf("%s missing or misplaced %q", arg, part)
			}
		}
	}
	for _, args := range [][]string{nil, {"unknown-command"}} {
		out, diag := runCLI(t, 2, args...)
		if out != "" || !strings.HasPrefix(diag, usage) {
			t.Errorf("%v: expected usage only on stderr", args)
		}
	}
}

func TestCLIVersionJSON(t *testing.T) {
	out, diag := runCLI(t, 0, "version")
	want, err := json.Marshal(map[string]string{
		"version": version, "commit": commit, "build_time": buildTime, "go_version": runtime.Version(),
	})
	if err != nil || diag != "" || out != string(want)+"\n" {
		t.Fatalf("unexpected version output %q, stderr %q", out, diag)
	}
}

func TestDemoOnce(t *testing.T) {
	for _, args := range [][]string{
		{"--live", "--once"}, {"--once", "--live"}, {"--live", "--once", "--no-serve"}, {"--live", "--once=false", "--no-serve"},
	} {
		if err := demo(args); err != nil {
			t.Fatal(args, err)
		}
		out, diag := runCLI(t, 0, append([]string{"demo"}, args...)...)
		if diag != "" || !strings.Contains(out, "500/1,000 delivered") || strings.Contains(out, "Live War-Room ") {
			t.Fatal(args, out, diag)
		}
	}
	if err := demo([]string{"--once"}); !errors.Is(err, invalid) {
		t.Fatal(err)
	}
	if out, diag := runCLI(t, 2, "demo", "--once"); out != "" || !strings.Contains(diag, invalid.Error()) {
		t.Fatal(out, diag)
	}
	// A false value must still try to start the interactive console.
	if err := demo([]string{"--live", "--once=false", "--listen", "invalid"}); err == nil || errors.Is(err, invalid) {
		t.Fatal(err)
	}
	runCLI(t, 1, "demo", "--live", "--once=false", "--listen", "invalid")
}

func checkColumns(t *testing.T, text string) {
	t.Helper()
	for line := range strings.SplitSeq(text, "\n") {
		if len([]rune(line)) > 80 {
			t.Errorf("line exceeds 80 columns: %q", line)
		}
	}
}

func TestRulesListColumns(t *testing.T) {
	var out strings.Builder
	if err := rulesCommand([]string{"list"}, &out); err != nil {
		t.Fatal(err)
	}
	checkColumns(t, out.String())
	for _, label := range []string{"D10 Export budget", "D11 MCP guard", "challenge_resource_reads=20", "block_resource_reads=40"} {
		if !strings.Contains(out.String(), label) {
			t.Fatal(label)
		}
	}
	text := out.String()
	if strings.Index(text, "D10 Export budget") > strings.Index(text, "D11 MCP guard") ||
		strings.Index(text, "D11 MCP guard") > strings.Index(text, "D08 Path sweep") ||
		strings.Index(text, "D11 MCP guard") > strings.Index(text, "Profiles") ||
		!strings.Contains(text, "sensitive_tools=") || !strings.Contains(text, "export") || !strings.Contains(text, "token") {
		t.Fatal(text)
	}
	for _, l := range []rules.Limits{{ChallengeBytes: 512, BlockBytes: 1024}, {BlockBytes: 1024}, {ChallengeBytes: 512}} {
		text := formatLimits(l)
		if l.ChallengeBytes > 0 && !strings.Contains(text, "challenge=512 bytes") || l.BlockBytes > 0 && !strings.Contains(text, "block=1024 bytes") {
			t.Fatal(text)
		}
	}
}

func TestSetupDiagnostics(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"doctor"}, "--runtime-config is required (example: trailglass doctor --runtime-config ./tg-deploy/runtime.json)"},
		{[]string{"doctor", "--target", "private", "--runtime-config", "private.json"}, "shield, authorize"},
		{[]string{"init", "--preset", "private"}, "--preset must be api"},
		{[]string{"init", "--preset", "api", "--out", "private"}, "--upstream is required"},
		{[]string{"init", "--upstream", "http://private.example"}, "--out is required"},
		{[]string{"init", "--mode", "private"}, "shadow, challenge, enforce"},
		{[]string{"shield", "--mode", "private"}, "shadow, challenge, enforce"},
		{[]string{"authorize", "--mode", "private"}, "shadow, challenge, enforce"},
	} {
		out, diag := runCLI(t, 2, tc.args...)
		if out != "" || !strings.Contains(diag, tc.want) || strings.Contains(diag, "private") {
			t.Errorf("unexpected setup diagnostic for %s: %q %q", tc.args[0], out, diag)
		}
	}
}
