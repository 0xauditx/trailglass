package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/0xauditx/trailglass/internal/config"
	"github.com/0xauditx/trailglass/internal/rules"
)

func TestShieldShortcuts(t *testing.T) {
	t.Chdir(t.TempDir())
	const upstream = "http://127.0.0.1:9000"
	base, err := rules.Load("")
	if err != nil {
		t.Fatal(err)
	}
	parseShield := func(args ...string) (config.RuntimeConfig, *rules.Snapshot) {
		t.Helper()
		r, _, err := runtimeFlags("shield", append([]string{"--upstream", upstream}, args...))
		if err != nil {
			t.Fatal(err)
		}
		return r, base.WithBudgetDefaults(r.APIPreset, r.MaxRecords, rules.Window(r.BudgetWindow))
	}
	r, pack := parseShield()
	if r.APIPreset || r.Mode != "shadow" || len(r.CredentialHeaders) != 0 || r.MCPErrorFormat != "" || pack.Hash() != base.Hash() {
		t.Fatal("bare shield changed")
	}
	r, pack = parseShield("--max-records", "501", "--window", "5m", "--mode", "enforce", "--mcp-error-format", "jsonrpc")
	e := pack.DetectorRules().ExfilBudget
	if !r.APIPreset || r.Mode != "enforce" || !slices.Equal(r.CredentialHeaders, []string{"Authorization", "X-API-Key"}) || r.SessionCookie != "" ||
		e.BlockScope != "route" || e.APIWarning != "observe" || e.BlockRecords != 501 || e.ChallengeRecords != 250 || time.Duration(e.Window) != 5*time.Minute || base.Hash() == pack.Hash() {
		t.Fatal(r, e)
	}
	var startup bytes.Buffer
	if err := formatShieldStartup(&startup, "dev", r, e, r.Listen, ""); err != nil || !strings.Contains(startup.String(), "api (in memory)") || !strings.Contains(startup.String(), "jsonrpc") {
		t.Fatal(err, startup.String())
	}
	r, pack = parseShield("--session-cookie=sid", "--credential-headers=X-Key", "--preset=api")
	if !r.APIPreset || r.SessionCookie != "sid" || !slices.Equal(r.CredentialHeaders, []string{"X-Key"}) || pack.DetectorRules().ExfilBudget.BlockScope != "route" {
		t.Fatal(r)
	}
	_, pack = parseShield("--max-records=1")
	if e := pack.DetectorRules().ExfilBudget; e.ChallengeRecords != 1 || e.BlockRecords != 1 {
		t.Fatal(e)
	}
	if entries, err := os.ReadDir("."); err != nil || len(entries) != 0 {
		t.Fatal("shortcut wrote files", err)
	}
	if err := initCommand([]string{"--upstream", upstream, "--out", "deploy", "--mcp-error-format=jsonrpc"}); err != nil {
		t.Fatal(err)
	}
	r, _ = parseShield("--runtime-config=deploy/runtime.json")
	if r.MCPErrorFormat != "jsonrpc" {
		t.Fatal(r)
	}
	r, pack = parseShield("--max-records=100", "--runtime-config=deploy/runtime.json", "--window=2m", "--mcp-error-format=http")
	e = pack.DetectorRules().ExfilBudget
	if r.APIPreset || r.SessionCookie != "sid" || len(r.CredentialHeaders) != 0 || r.MCPErrorFormat != "http" || e.ChallengeRecords != 50 || e.BlockRecords != 100 ||
		time.Duration(e.Window) != 2*time.Minute || e.BlockScope != "identity" || e.APIWarning != "pow" {
		t.Fatal(r, e)
	}
	for _, value := range []string{"", "http", "jsonrpc", "bad"} {
		_, err := config.LoadRuntime(strings.NewReader(`{"mcp_error_format":"` + value + `"}`))
		if (value == "bad") != (err != nil) {
			t.Fatal(value, err)
		}
	}
}

func TestInvalidShieldShortcuts(t *testing.T) {
	for _, tc := range [][]string{
		{"shield", "--max-records", "0"}, {"shield", "--max-records", "-1"}, {"shield", "--max-records", "private"},
		{"shield", "--window", "999ms"}, {"shield", "--window", "25h"}, {"shield", "--window", "private"},
		{"shield", "--preset", "private"}, {"shield", "--preset", "api", "--runtime-config", "private"},
		{"shield", "--mcp-error-format", "private"}, {"init", "--mcp-error-format", "private"},
	} {
		_, diag := runCLI(t, 2, tc...)
		if !strings.Contains(diag, tc[1]) || strings.Contains(diag, "private") {
			t.Fatal(diag)
		}
	}
}

func TestRulesTestMCPToolOverrides(t *testing.T) {
	packs, err := effectivePacks("")
	if err != nil {
		t.Fatal(err)
	}
	if err := updateBudget(packs, map[string]json.RawMessage{"route_overrides": json.RawMessage(`[
		{"path_prefix":"/mcp","challenge_records":5,"block_records":10,"challenge_pages":1,"block_pages":2},
		{"path_prefix":"/mcp/tool/list_customers","challenge_records":2,"block_records":4,"challenge_pages":1,"block_pages":2}
	]`)}); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "behaviors.json"), packs["behaviors.json"].Data, 0600); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]int{"list_customers": 4, "get_order": 10, "../list_customers": 10} {
		var buf bytes.Buffer
		if err := rulesCommand([]string{"test", "--rules-dir", dir, "--method", "POST", "--path", "/mcp", "--header", "Content-Type: application/json", "--body", `{"jsonrpc":"2.0","id":"private","method":"tools/call","params":{"name":"` + name + `"}}`, "--json"}, &buf); err != nil {
			t.Fatal(err)
		}
		var got struct {
			Limits rules.Limits `json:"d10_limits"`
		}
		if json.Unmarshal(buf.Bytes(), &got) != nil || got.Limits.BlockRecords != want || strings.Contains(buf.String(), "private") {
			t.Fatal(name, buf.String())
		}
	}
}
