package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/0xauditx/trailglass/internal/engine"
	"github.com/0xauditx/trailglass/internal/event"
	"github.com/0xauditx/trailglass/internal/policy"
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
