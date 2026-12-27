package auditlog

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/0xauditx/trailglass/internal/enforce"
)

func TestRotationAndRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "decisions.jsonl")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	info, err := os.Stat(path)
	if err != nil || info.Mode() != 0600 {
		t.Fatal("not private")
	}
	d := enforce.DecisionRecord{
		DecisionID: "d_one", DecidedAt: time.Now().UTC(), TenantRef: "tenant", Mode: enforce.ModeEnforce, Action: enforce.ActionBlock, WouldAction: enforce.ActionBlock,
		Scope: enforce.Session, TargetRef: "ses_1", DetectorID: "D10", ReasonCodes: []string{enforce.ExfilBlock}, EvidenceRefs: []string{"mr_one"},
		JA4: "t13d1516h2_8daaf6152771_ab7e3b40a677", PolicyVersion: "v1", ExpiresAt: time.Now().Add(time.Minute).UTC(), Degraded: true,
		IssuedMarkerRef: "private_marker", BudgetRouteKey: "/private/path",
	}
	l.Log(d)
	d.ReasonCodes[0] = "Cookie: private"
	d.EvidenceRefs[0] = "Bearer private"
	d.DecisionID = "d_two"
	d.TargetRef = "192.0.2.1"
	d.JA4 = "/private"
	old := path + ".1"
	if err := os.Rename(path, old); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(old, path); err != nil {
		t.Fatal(err)
	}
	if l.Reopen() == nil {
		t.Fatal("accepted symlink")
	}
	if _, err := Open(path); err == nil {
		t.Fatal("followed symlink")
	}
	l.Log(d)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := l.Reopen(); err != nil {
		t.Fatal(err)
	}
	d.DecisionID = "d_three"
	l.Log(d)
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(l.Reopen(), os.ErrClosed) {
		t.Fatal("reopened closed logger")
	}
	again, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	d.DecisionID = "d_four"
	again.Log(d)
	if err := again.Close(); err != nil {
		t.Fatal(err)
	}
	for name, ids := range map[string][]string{old: {"d_one", "d_two"}, path: {"d_three", "d_four"}} {
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(string(raw), "\n")
		if len(lines) != 3 || lines[2] != "" || strings.Contains(string(raw), "private") || strings.Contains(string(raw), "192.0.2.1") {
			t.Fatal("invalid or unsafe JSONL")
		}
		for i, id := range ids {
			var row map[string]any
			if err := json.Unmarshal([]byte(lines[i]), &row); err != nil || len(row) != 16 || row["decision_id"] != id || row["event_kind"] != "trailglass_decision" || row["timestamp"] != d.DecidedAt.Format(time.RFC3339Nano) {
				t.Fatal("bad schema or order", err)
			}
			if id == "d_one" && (!strings.Contains(lines[i], enforce.ExfilBlock) || !strings.Contains(lines[i], "mr_one")) {
				t.Fatal("retained caller slices")
			}
		}
	}
}

func TestExemptionID(t *testing.T) {
	for _, id := range []string{"ci-export", "", "192.0.2.1", "Bearer_private"} {
		raw, err := json.Marshal(project(enforce.DecisionRecord{ExemptionID: id}))
		if err != nil {
			t.Fatal(err)
		}
		var row map[string]any
		if err := json.Unmarshal(raw, &row); err != nil {
			t.Fatal(err)
		}
		got, present := row["exemption_id"]
		if present != (id == "ci-export") || present && got != id {
			t.Errorf("exemption_id for %q: got %v, present %t", id, got, present)
		}
	}
}

func TestBoundedQueue(t *testing.T) {
	l := &Logger{queue: make(chan entry, capacity)}
	for range 4097 {
		l.Log(enforce.DecisionRecord{})
	}
	if len(l.queue) != 4096 || l.Dropped() != 1 {
		t.Fatal("wrong queue or drop count")
	}
}

func TestConcurrentClose(t *testing.T) {
	l, err := Open(filepath.Join(t.TempDir(), "audit"))
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 100 {
				l.Log(enforce.DecisionRecord{})
			}
			if err := l.Reopen(); err != nil && !errors.Is(err, os.ErrClosed) {
				t.Error(err)
			}
		}()
	}
	if err = l.Close(); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
}

func TestStdout(t *testing.T) {
	saved := os.Stdout
	f, err := os.CreateTemp(t.TempDir(), "stdout")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	os.Stdout = f
	defer func() { os.Stdout = saved }()
	l, err := Open("-")
	if err != nil {
		t.Fatal(err)
	}
	l.Log(enforce.DecisionRecord{DecisionID: "d_stdout"})
	if err := errors.Join(l.Reopen(), l.Close()); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Stat(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(f.Name())
	if err != nil || !json.Valid(raw) || !strings.Contains(string(raw), "d_stdout") {
		t.Fatal("missing stdout record")
	}
}

func TestRejectPublicLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit")
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if l, err := Open(path); err == nil {
		l.Close()
		t.Fatal("accepted public audit file")
	}
}

func TestWriteFailure(t *testing.T) {
	f, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	// A read-only descriptor fails every write. Errors must reach both the
	// operator metric and the owner closing the logger.
	l := &Logger{path: "-", queue: make(chan entry, capacity), done: make(chan struct{})}
	go l.run(f)
	l.Log(enforce.DecisionRecord{})
	l.Log(enforce.DecisionRecord{})
	if err := l.Close(); err == nil || l.Dropped() != 2 {
		t.Fatal("unreported write failure")
	}
}

func TestRouteAllowanceProjection(t *testing.T) {
	for _, id := range []string{"ra_incident", "", "192.0.2.1"} {
		d := project(enforce.DecisionRecord{RouteAllowanceID: id, ExemptionID: "ci_export"})
		if d.ExemptionID != "ci_export" || (d.RouteAllowanceID != "") != (id == "ra_incident") {
			t.Fatal("invalid allowance projection")
		}
	}
}
