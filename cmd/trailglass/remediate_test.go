package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/0xauditx/trailglass/internal/enforce"
)

func TestRemediateCommand(t *testing.T) {
	dir := t.TempDir()
	cfg, in, block, journal := filepath.Join(dir, "config"), filepath.Join(dir, "decisions"), filepath.Join(dir, "deny"), filepath.Join(dir, "audit")
	data := fmt.Sprintf(`{"blockfile":{"path":%q,"format":"json","tenant":"lab","scope":"session"}}`, block)
	if err := os.WriteFile(cfg, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	v := enforce.DecisionRecord{TenantRef: "lab", DecisionID: "d_1", Scope: enforce.Session, TargetRef: "ref_1", Action: enforce.ActionBlock, ExpiresAt: time.Now().UTC().Add(time.Minute)}
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(in, b, 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"remediate", "--config", cfg, "--input", in, "--journal", journal}
	if err := run(args); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(journal); !os.IsNotExist(err) {
		t.Fatal("unexpected journal")
	}
	if err := run(append(args, "--enable-apply", "--dry-run")); err == nil {
		t.Fatal("conflicting flags")
	}
	if err := run(append(args, "--enable-apply")); err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile(block)
	var got map[string]time.Time
	if err != nil || json.Unmarshal(content, &got) != nil || !got[v.TargetRef].Equal(v.ExpiresAt) {
		t.Fatal("incorrect application")
	}
}
