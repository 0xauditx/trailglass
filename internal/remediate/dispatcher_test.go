package remediate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/0xauditx/trailglass/internal/enforce"
)

func fixture(t *testing.T) (Config, enforce.DecisionRecord) {
	dir := t.TempDir()
	c := Config{Journal: filepath.Join(dir, "audit"), Workers: 1, Blockfile: &BlockfileConfig{Path: filepath.Join(dir, "list"), Tenant: "tenant", Scope: enforce.Session, Format: "json"}}
	v := enforce.DecisionRecord{TenantRef: "tenant", DecisionID: "one", Action: enforce.ActionBlock, Scope: enforce.Session, TargetRef: "subject", ExpiresAt: time.Now().UTC().Add(time.Minute)}
	return c, v
}
func open(t *testing.T, c Config) *Dispatcher {
	t.Helper()
	d, err := Open(c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Error(err)
		}
	})
	return d
}

func TestDryRun(t *testing.T) {
	c, v := fixture(t)
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("unexpected HTTP") }))
	defer s.Close()
	c.Notify = []NotifyConfig{{Kind: "lark", URL: s.URL}}
	d := open(t, c)
	d.OnAction(v)
	if err := d.Wait(t.Context()); err != nil {
		t.Fatal(err)
	}
	files, err := os.ReadDir(filepath.Dir(c.Journal))
	if err != nil || len(files) != 0 || len(d.Receipts()) != 2 {
		t.Fatal(err, len(files))
	}
	for _, r := range d.Receipts() {
		if r.State != "canceled" || r.Note != "dry run" || r.Attempts != 0 {
			t.Fatal(r)
		}
	}
}

func TestQueuedCancellationAndJournalLock(t *testing.T) {
	c, v := fixture(t)
	var calls atomic.Int32
	started, release := make(chan struct{}), make(chan struct{})
	c.EnableApply = true
	c.Blockfile.Validate = func(ctx context.Context, path string) error {
		if calls.Add(1) == 1 {
			close(started)
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-release:
			}
		}
		return nil
	}
	d := open(t, c)
	if _, err := Open(c); err == nil {
		t.Fatal("shared journal writer")
	}
	d.OnAction(v)
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("missing write")
	}
	v.DecisionID = "two"
	v.TargetRef = "second"
	d.OnAction(v)
	d.CancelAndRevoke("tenant", v.Scope, v.TargetRef)
	d.CancelAndRevoke("tenant", v.Scope, "subject")
	close(release)
	if err := d.Wait(t.Context()); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(c.Blockfile.Path)
	if err != nil || string(b) != "{}\n" || calls.Load() != 2 {
		t.Fatal(err, string(b), calls.Load())
	}
	rows := d.Receipts()
	if rows[len(rows)-1].State != "canceled" {
		t.Fatal(rows)
	}
}

func TestRollbackGeo(t *testing.T) {
	c, v := fixture(t)
	c.EnableApply = true
	v.Scope = enforce.Network
	c.Blockfile.Scope = v.Scope
	c.Blockfile.Format = "geo"
	c.Blockfile.Addresses = map[string]string{"subject": "192.0.2.10", "extra": "2001:db8::1"}
	c.Blockfile.Validate = func(ctx context.Context, path string) error {
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if bytes.Contains(b, []byte("2001:db8")) {
			return errors.New("invalid candidate")
		}
		return nil
	}
	d := open(t, c)
	d.OnAction(v)
	if err := d.Wait(t.Context()); err != nil {
		t.Fatal(err)
	}
	v.DecisionID = "second"
	v.TargetRef = "extra"
	d.OnAction(v)
	if d.Wait(t.Context()) == nil {
		t.Fatal("expected validation error")
	}
	b, err := os.ReadFile(c.Blockfile.Path)
	if err != nil || !strings.HasPrefix(string(b), "192.0.2.10 1;") || bytes.Contains(b, []byte("2001:db8")) {
		t.Fatal("unvalidated content")
	}
	files, err := os.ReadDir(filepath.Dir(c.Journal))
	if err != nil || len(files) != 2 {
		t.Fatal("temporary file leaked")
	}
}

func TestPendingIdentityNeverReplayed(t *testing.T) {
	c, v := fixture(t)
	c.Blockfile = nil
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("replayed pending revocation") }))
	defer s.Close()
	c.Identity = &IdentityConfig{Tenant: v.TenantRef, EndpointURL: s.URL, SigningKey: strings.Repeat("x", 32)}
	c.EnableApply = true
	r := Receipt{DecisionID: v.DecisionID, TargetRef: v.TargetRef, TenantRef: v.TenantRef, Adapter: "identity", Scope: v.Scope, Operation: "apply", State: "pending", Attempts: 1, ExpiresAt: v.ExpiresAt}
	r.ActionID = actionID(r)
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(c.Journal, append(b, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	d := open(t, c)
	d.OnAction(v)
	if d.Wait(t.Context()) == nil {
		t.Fatal("unknown outcome reported as successful")
	}
	rows := d.Receipts()
	if len(rows) != 2 || rows[1].State != "failed" || rows[1].Attempts != 1 {
		t.Fatal(rows)
	}
}

func TestBoundedAdmission(t *testing.T) {
	c, v := fixture(t)
	c.EnableApply = true
	started, release := make(chan struct{}), make(chan struct{})
	var first atomic.Bool
	c.Blockfile.Validate = func(ctx context.Context, path string) error {
		if first.CompareAndSwap(false, true) {
			close(started)
			select {
			case <-release:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		return nil
	}
	d := open(t, c)
	defer close(release)
	d.OnAction(v)
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("no worker")
	}
	// With the only worker held inside validation, admissions remain nonblocking.
	if cap(d.queue) != 1024 {
		t.Fatal("queue capacity")
	}
	for i := range 1025 {
		v.DecisionID = "decision_" + strconv.Itoa(i)
		v.TargetRef = "client_" + strconv.Itoa(i)
		d.OnAction(v)
	}
	if d.Dropped() != 1 || len(d.queue) != 1024 {
		t.Fatal("full queue")
	}
	// Cancel the accepted jobs before releasing the only writer.
	d.mu.Lock()
	for _, x := range d.actions {
		x.cancel = true
	}
	d.mu.Unlock()
}
