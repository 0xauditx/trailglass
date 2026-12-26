package remediate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/0xauditx/trailglass/internal/config"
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

func TestIPResolver(t *testing.T) {
	r := NewIPResolver(2)
	addr := netip.MustParseAddr("::ffff:192.0.2.7")
	r.Observe("first", "ref", addr, 0)
	if _, ok := r.Resolve("other", "ref"); ok {
		t.Fatal("cross-tenant resolution")
	}
	if got, ok := r.Resolve("first", "ref"); !ok || got != addr.Unmap() {
		t.Fatal(got)
	}
	r.Observe("first", "invalid", netip.Addr{}, 0)
	r.Observe("first", "zone", netip.MustParseAddr("fe80::1%example"), 0)
	r.Observe("second", "ref", addr, 0)
	r.Observe("first", "ref", addr, 0)
	r.Observe("first", "short", addr, time.Millisecond)
	if _, ok := r.Resolve("second", "ref"); ok {
		t.Fatal("capacity exceeded")
	}
	time.Sleep(2 * time.Millisecond)
	if _, ok := r.Resolve("first", "short"); ok {
		t.Fatal("expired address")
	}
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r.Observe("first", "ref", addr, 0)
			if got, ok := r.Resolve("first", "ref"); !ok || got != addr.Unmap() {
				t.Error("lost update")
			}
		}()
	}
	wg.Wait()
	b, err := json.Marshal(Config{Resolver: r, Cooldown: config.Duration(time.Second), SweepInterval: config.Duration(time.Second)})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(b, []byte("192.0.2")) || bytes.Contains(b, []byte("Resolver")) {
		t.Fatal("serialized resolver")
	}
}

func readTestFile(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func lastReceipt(t *testing.T, d *Dispatcher) Receipt {
	t.Helper()
	rows := d.Receipts()
	if len(rows) == 0 {
		t.Fatal("missing receipt")
	}
	return rows[len(rows)-1]
}

func TestDynamicCloudflareRecovery(t *testing.T) {
	for _, scenario := range []string{"applied", "pending_apply", "pending_delete", "retry_delete", "retry_status"} {
		t.Run(scenario, func(t *testing.T) {
			c, v := fixture(t)
			c.Blockfile = nil
			c.EnableApply = true
			c.Cooldown = config.Duration(80 * time.Millisecond)
			c.SweepInterval = config.Duration(time.Minute)
			c.Failures = 1
			c.Resolver = NewIPResolver(4)
			v.Scope = enforce.Network
			const ip = "192.0.2.14"
			c.Resolver.Observe(v.TenantRef, v.TargetRef, netip.MustParseAddr(ip), time.Minute)
			var posts, deletes, checks, deleteChecks atomic.Int32
			var restarting atomic.Bool
			var tag atomic.Value
			const root = "/accounts/account/rules/lists/"
			const items = root + "list/items"
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "Bearer test" {
					t.Error("missing authentication")
				}
				if restarting.Load() && r.URL.Query().Get("search") != "" {
					t.Error("attempted IP lookup after restart")
				}
				switch r.Method + " " + r.URL.Path {
				case "GET " + items:
					if posts.Load() == 0 {
						if r.URL.Query().Get("search") != ip {
							t.Error("missing live search")
						}
						w.Write([]byte(`{"success":true,"result":[]}`))
						return
					}
					if restarting.Load() && r.URL.Query().Get("cursor") == "" {
						w.Write([]byte(`{"success":true,"result":[{"id":"foreign","comment":"other"}],"result_info":{"cursors":{"after":"next"}}}`))
						return
					}
					json.NewEncoder(w).Encode(cfResponse[[]listItem]{Success: true, Result: []listItem{{ID: "owned", IP: ip, Comment: tag.Load().(string)}}})
				case "POST " + items:
					var payload []listItem
					if json.NewDecoder(r.Body).Decode(&payload) != nil || len(payload) != 1 || payload[0].IP != ip || !strings.HasPrefix(payload[0].Comment, "trailglass:") {
						t.Error("incorrect POST")
						w.WriteHeader(400)
						return
					}
					tag.Store(payload[0].Comment)
					posts.Add(1)
					w.Write([]byte(`{"success":true,"result":{"operation_id":"adding"}}`))
				case "DELETE " + items:
					var payload struct {
						Items []listItem `json:"items"`
					}
					if json.NewDecoder(r.Body).Decode(&payload) != nil || len(payload.Items) != 1 || payload.Items[0].ID != "owned" || payload.Items[0].IP != "" {
						t.Error("incorrect DELETE")
					}
					if deletes.Add(1) == 1 && scenario == "retry_delete" {
						w.WriteHeader(503)
						return
					}
					w.Write([]byte(`{"success":true,"result":{"operation_id":"removing"}}`))
				case "GET " + root + "bulk_operations/adding":
					data, err := os.ReadFile(c.Journal)
					if err != nil || !bytes.Contains(data, []byte(`"operation_id":"adding"`)) {
						t.Error("polled before durable operation ID")
					}
					if checks.Add(1) == 1 && scenario == "retry_status" {
						w.WriteHeader(503)
						return
					}
					w.Write([]byte(`{"success":true,"result":{"status":"completed"}}`))
				case "GET " + root + "bulk_operations/removing":
					deleteChecks.Add(1)
					w.Write([]byte(`{"success":true,"result":{"status":"completed"}}`))
				default:
					t.Error("unexpected Cloudflare call")
					w.WriteHeader(400)
				}
			}))
			defer s.Close()
			c.Cloudflare = &CloudflareConfig{BaseURL: s.URL, Tenant: v.TenantRef, AccountID: "account", ListID: "list", APIToken: "test"}
			d := open(t, c)
			d.OnAction(v)
			if err := d.Wait(t.Context()); scenario == "retry_status" {
				if err == nil || lastReceipt(t, d).OperationID != "adding" {
					t.Fatal("lost interrupted operation")
				}
				time.Sleep(c.Cooldown.Std() + time.Millisecond)
				d.sweep()
				if d.Wait(t.Context()) == nil {
					t.Fatal("cumulative failure lost")
				}
			} else if err != nil {
				t.Fatal(err)
			}
			if r := lastReceipt(t, d); r.ItemID != "owned" || r.State != "applied" {
				t.Fatal(r)
			}
			if scenario == "pending_delete" {
				d.CancelAndRevoke(v.TenantRef, v.Scope, v.TargetRef)
				if err := d.Wait(t.Context()); err != nil {
					t.Fatal(err)
				}
			}
			if err := d.Close(); err != nil {
				t.Fatal(err)
			}
			journal := readTestFile(t, c.Journal)
			if bytes.Contains(journal, []byte(ip)) {
				t.Fatal("IP in journal")
			}
			if scenario == "pending_apply" || scenario == "pending_delete" {
				// Simulate a crash just after the synced operation checkpoint.
				op := "adding"
				if scenario == "pending_delete" {
					op = "removing"
				}
				off := bytes.Index(journal, []byte(`"operation_id":"`+op+`"`))
				if off < 0 {
					t.Fatal("missing operation checkpoint")
				}
				end := off + bytes.IndexByte(journal[off:], '\n') + 1
				if err := os.WriteFile(c.Journal, journal[:end], 0600); err != nil {
					t.Fatal(err)
				}
			}
			restarting.Store(true)
			c.Resolver = &IPResolver{}
			d = open(t, c)
			if err := d.Wait(t.Context()); err != nil {
				t.Fatal(err)
			}
			if scenario != "pending_delete" {
				if r := lastReceipt(t, d); r.ItemID != "owned" || r.State != "applied" {
					t.Fatal(r)
				}
				d.CancelAndRevoke(v.TenantRef, v.Scope, v.TargetRef)
			}
			wantDeletes := int32(1)
			if err := d.Wait(t.Context()); scenario == "retry_delete" {
				if err == nil || lastReceipt(t, d).State != "failed" {
					t.Fatal("missing failure")
				}
				d.sweep()
				if d.Wait(t.Context()) == nil || deletes.Load() != 1 {
					t.Fatal("retry before cooldown")
				}
				time.Sleep(c.Cooldown.Std() + time.Millisecond)
				d.sweep()
				if d.Wait(t.Context()) == nil {
					t.Fatal("missing cumulative failure")
				}
				wantDeletes = 2
			} else if err != nil {
				t.Fatal(err)
			}
			if lastReceipt(t, d).State != "revoked" || posts.Load() != 1 || deletes.Load() != wantDeletes {
				t.Fatal(lastReceipt(t, d), posts.Load(), deletes.Load())
			}
			if scenario == "pending_apply" && checks.Load() != 2 || scenario == "pending_delete" && deleteChecks.Load() != 2 {
				t.Fatal("operation not resumed")
			}
			if bytes.Contains(readTestFile(t, c.Journal), []byte(ip)) {
				t.Fatal("IP in recovery journal")
			}
		})
	}
}

func TestDynamicGeoRestart(t *testing.T) {
	c, v := fixture(t)
	c.EnableApply = true
	c.Resolver = &IPResolver{}
	c.Blockfile.AllowDynamicIP = true
	c.Blockfile.Format = "geo"
	c.Blockfile.Scope = enforce.Network
	c.SweepInterval = config.Duration(time.Minute)
	v.Scope = enforce.Network
	const first = "2001:db8::8"
	const second = "192.0.2.7"
	c.Resolver.Observe(v.TenantRef, v.TargetRef, netip.MustParseAddr(first), 0)
	c.Resolver.Observe(v.TenantRef, "other", netip.MustParseAddr(second), 0)
	d := open(t, c)
	v.ExpiresAt = time.Now().UTC().Add(600 * time.Millisecond)
	expires := v.ExpiresAt
	d.OnAction(v)
	v.TargetRef = "other"
	v.DecisionID = "two"
	v.ExpiresAt = time.Now().UTC().Add(time.Minute)
	d.OnAction(v)
	if err := d.Wait(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	b := readTestFile(t, c.Blockfile.Path)
	if !bytes.Contains(b, []byte(first+" 1; # ref subject expires ")) || !bytes.Contains(b, []byte(second)) {
		t.Fatal("missing geo rows")
	}
	c.Resolver = &IPResolver{}
	d = open(t, c)
	if !bytes.Equal(b, readTestFile(t, c.Blockfile.Path)) {
		t.Fatal("lost active geo row")
	}
	time.Sleep(time.Until(expires))
	d.sweep()
	if err := d.Wait(t.Context()); err != nil {
		t.Fatal(err)
	}
	b = readTestFile(t, c.Blockfile.Path)
	if bytes.Contains(b, []byte(first)) || !bytes.Contains(b, []byte(second)) || lastReceipt(t, d).State != "expired" {
		t.Fatal("incorrect expiry")
	}
	d.CancelAndRevoke(v.TenantRef, v.Scope, v.TargetRef)
	if err := d.Wait(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(readTestFile(t, c.Blockfile.Path)) != 0 {
		t.Fatal("stale geo row")
	}
	journal := readTestFile(t, c.Journal)
	if bytes.Contains(journal, []byte(first)) || bytes.Contains(journal, []byte(second)) {
		t.Fatal("address in journal")
	}
}

func TestDynamicConfigAndMapPrivacy(t *testing.T) {
	c, v := fixture(t)
	c.EnableApply = true
	c.Blockfile.Format = "geo"
	c.Blockfile.Scope = enforce.Network
	v.Scope = enforce.Network
	if _, err := Open(c); err == nil {
		t.Fatal("geo missing explicit opt-in")
	}
	c.Blockfile.AllowDynamicIP = true
	c.Blockfile.Addresses = map[string]string{"subject": "bad"}
	if _, err := Open(c); err == nil {
		t.Fatal("invalid static geo address")
	}
	c.Resolver = &IPResolver{}
	c.Resolver.Observe(v.TenantRef, v.TargetRef, netip.MustParseAddr("192.0.2.5"), 0)
	c.Blockfile.Format = "map"
	c.Blockfile.Addresses = map[string]string{"subject": "192.0.2.8"}
	d := open(t, c)
	d.OnAction(v)
	if err := d.Wait(t.Context()); err != nil {
		t.Fatal(err)
	}
	if b := readTestFile(t, c.Blockfile.Path); !bytes.HasPrefix(b, []byte("subject 1;")) || bytes.Contains(b, []byte("192.0.2")) {
		t.Fatal("map privacy")
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	c.Blockfile = nil
	c.EnableApply = false
	c.Resolver = nil
	c.Cloudflare = &CloudflareConfig{Tenant: "tenant", AccountID: "account", ListID: "list", APIToken: "test"}
	if _, err := Open(c); err == nil {
		t.Fatal("missing IP source")
	}
	c.Cloudflare.AllowDynamicIP = true
	open(t, c)
	c.Cloudflare.Addresses = map[string]string{"subject": "invalid"}
	if _, err := Open(c); err == nil {
		t.Fatal("invalid static Cloudflare address")
	}
}

func TestCredentialNotificationWithoutRevocation(t *testing.T) {
	c, v := fixture(t)
	c.EnableApply = true
	c.Blockfile = nil
	var revoked, notified atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/identity":
			revoked.Add(1)
		case "/generic", "/slack", "/feishu":
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Error(err)
			}
			if r.URL.Path == "/generic" && body["scope"] != "credential" && body["scope"] != "session" {
				t.Error("unknown scope")
			}
			notified.Add(1)
		default:
			t.Error("unexpected endpoint")
		}
		w.WriteHeader(204)
	}))
	defer server.Close()
	c.Identity = &IdentityConfig{Tenant: v.TenantRef, EndpointURL: server.URL + "/identity", SigningKey: strings.Repeat("x", 32)}
	for _, kind := range []string{"generic", "slack", "feishu"} {
		c.Notify = append(c.Notify, NotifyConfig{Kind: kind, URL: server.URL + "/" + kind})
	}
	d := open(t, c)
	idp := d.adapters["identity"]
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	credential := v
	credential.Scope, credential.TargetRef = enforce.ScopeCredential, "cred_"+strings.Repeat("A", 43)
	receipt := Receipt{TenantRef: v.TenantRef, DecisionID: v.DecisionID, Scope: credential.Scope, TargetRef: credential.TargetRef, Adapter: "identity"}
	if valid(receipt) || idp.accepts(credential) || idp.canRecover(receipt) || idp.execute(ctx, &receipt) == nil {
		t.Fatal("identity adapter accepted credential")
	}
	for _, scope := range []enforce.Scope{enforce.Network, enforce.FingerprintNet, enforce.HoneyKey, "unknown"} {
		if idp.accepts(enforce.DecisionRecord{Scope: scope, TenantRef: v.TenantRef}) {
			t.Fatal("non-session accepted")
		}
	}
	if !idp.accepts(v) || idp.accepts(enforce.DecisionRecord{Scope: enforce.Session, TenantRef: "other"}) {
		t.Fatal("session tenant boundary")
	}
	if err := d.Submit(credential); err != nil {
		t.Fatal(err)
	}
	if err := d.Wait(ctx); err != nil {
		t.Fatal(err)
	}
	if notified.Load() != 3 || revoked.Load() != 0 {
		t.Fatal("unexpected deliveries", notified.Load(), revoked.Load())
	}
	for _, r := range d.Receipts() {
		if r.Scope != enforce.ScopeCredential || r.TargetRef != credential.TargetRef || r.Adapter == "identity" {
			t.Fatal("invalid credential receipt")
		}
	}
	v.DecisionID = "two"
	if err := d.Submit(v); err != nil {
		t.Fatal(err)
	}
	if err := d.Wait(ctx); err != nil {
		t.Fatal(err)
	}
	if revoked.Load() != 1 {
		t.Fatal("verified session not revoked")
	}
}

func TestCredentialCannotUseGeoBlockfile(t *testing.T) {
	cfg, _ := fixture(t)
	cfg.Blockfile.Scope = enforce.ScopeCredential
	cfg.Blockfile.Format = "geo"
	cfg.Blockfile.AllowDynamicIP = true
	if _, err := blockfile(*cfg.Blockfile, nil, false); err == nil {
		t.Fatal("credential accepted for IP blocking")
	}
	cfg.Blockfile.Format = "json"
	if _, err := blockfile(*cfg.Blockfile, nil, false); err != nil {
		t.Fatal(err)
	}
}
