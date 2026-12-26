package remediate

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/evidence"
)

func TestNotificationClassification(t *testing.T) {
	c, v := fixture(t)
	c.EnableApply, c.Blockfile = true, nil
	type delivery struct {
		path string
		body map[string]any
	}
	deliveries := make(chan delivery, 4)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		if r.Method != http.MethodPost || json.NewDecoder(r.Body).Decode(&body) != nil {
			t.Error("invalid webhook request")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		select {
		case deliveries <- delivery{r.URL.Path, body}:
		default:
			t.Error("unexpected extra delivery")
		}
	}))
	defer server.Close()
	for _, kind := range []string{"slack", "feishu", "generic"} {
		c.Notify = append(c.Notify, NotifyConfig{Kind: kind, URL: server.URL + "/" + kind})
	}
	d := open(t, c)
	future := v.ExpiresAt
	for i, tc := range []struct {
		id, detector string
		lifecycle    string
	}{
		{"D08", "D08", "persistent"},
		{"D09", "D09", "single_request"},
		{"D10", "D10", "persistent"},
		{"D11", "D11", "single_request"},
		{"untrusted_external_label", "policy", "single_request"},
	} {
		v.DecisionID = "decision_" + strconv.Itoa(i)
		v.DetectorID, v.Action = tc.id, enforce.ActionBlock
		v.ExpiresAt = time.Time{}
		if tc.lifecycle == "persistent" {
			v.ExpiresAt = future
		}
		d.OnAction(v)
		if err := d.Wait(t.Context()); err != nil || d.Dropped() != 0 {
			t.Fatalf("%s: wait=%v dropped=%d", tc.id, err, d.Dropped())
		}
		ref := evidence.ID(v.TenantRef, v.TargetRef, v.DetectorID)
		text := "Trailglass BLOCK · " + tc.detector + " · session · " + ref[:16] + " · " + tc.lifecycle
		want := map[string]map[string]any{
			"/slack":   {"text": text},
			"/feishu":  {"msg_type": "text", "content": map[string]any{"text": text}},
			"/generic": {"action": "block", "detector": tc.detector, "scope": "session", "reference": ref, "lifecycle": tc.lifecycle},
		}
		if len(deliveries) != len(want) {
			t.Fatalf("%s: got %d deliveries", tc.id, len(deliveries))
		}
		for range 3 {
			got := <-deliveries
			if !reflect.DeepEqual(got.body, want[got.path]) {
				t.Errorf("%s %s: got %v, want %v", tc.id, got.path, got.body, want[got.path])
			}
			delete(want, got.path)
		}
	}
	// Challenge decisions must not trigger noisy webhook alerts or drops.
	v.DecisionID, v.DetectorID, v.Action, v.ExpiresAt = "challenge_ignored", "D09", enforce.ActionChallenge, time.Time{}
	d.OnAction(v)
	if err := d.Wait(t.Context()); err != nil || d.Dropped() != 0 || len(deliveries) != 0 {
		t.Fatalf("challenge alert leaked: err=%v dropped=%d deliveries=%d", err, d.Dropped(), len(deliveries))
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	reopened := open(t, c)
	if err := reopened.Wait(t.Context()); err != nil || len(deliveries) != 0 {
		t.Fatal("notification replayed after restart", err)
	}
}

func TestEnforcementSkipsRequestActions(t *testing.T) {
	c, v := fixture(t)
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("unexpected enforcement request")
	}))
	defer server.Close()
	c.EnableApply = true
	c.Identity = &IdentityConfig{Tenant: v.TenantRef, EndpointURL: server.URL, SigningKey: strings.Repeat("x", 32)}
	c.Cloudflare = &CloudflareConfig{
		Tenant: v.TenantRef, BaseURL: server.URL, AccountID: "account", ListID: "list",
		APIToken: "test", Addresses: map[string]string{v.TargetRef: "192.0.2.1"},
	}
	d := open(t, c)
	v.DetectorID = "D11"
	future := v.ExpiresAt
	for _, scope := range []enforce.Scope{enforce.Session, enforce.Network} {
		v.Scope = scope
		v.DecisionID, v.Action, v.ExpiresAt = "block_"+string(scope), enforce.ActionBlock, time.Time{}
		d.OnAction(v)
		v.DecisionID, v.Action, v.ExpiresAt = "challenge_"+string(scope), enforce.ActionChallenge, future
		d.OnAction(v)
	}
	if err := d.Wait(t.Context()); err != nil || d.Dropped() != 0 || len(d.Receipts()) != 0 {
		t.Fatalf("wait=%v dropped=%d receipts=%v", err, d.Dropped(), d.Receipts())
	}
	if _, err := os.Stat(c.Blockfile.Path); !os.IsNotExist(err) {
		t.Fatal("unexpected blockfile", err)
	}
}

func TestDispatcherRejectsMalformedDecisions(t *testing.T) {
	c, v := fixture(t)
	c.Notify = []NotifyConfig{{Kind: "lark", URL: "http://127.0.0.1/"}}
	d := open(t, c)
	v.DetectorID, v.ExpiresAt = "D11", time.Time{}
	for i, change := range []func(*enforce.DecisionRecord){
		func(r *enforce.DecisionRecord) { r.ExpiresAt = time.Now().Add(-time.Minute) },
		func(r *enforce.DecisionRecord) { r.TenantRef = "" },
		func(r *enforce.DecisionRecord) { r.Scope = "unknown" },
		func(r *enforce.DecisionRecord) { r.TargetRef = "" },
		func(r *enforce.DecisionRecord) { r.DecisionID = "" },
		func(r *enforce.DecisionRecord) { r.Action = "unknown" },
	} {
		bad := v
		change(&bad)
		d.OnAction(bad)
		if d.Dropped() != uint64(i+1) {
			t.Fatalf("malformed decision %d was not rejected", i)
		}
	}
	for _, action := range []enforce.Action{enforce.ActionAllow, enforce.ActionDecoyIsolate, enforce.ActionBlock} {
		v.Action, v.Degraded = action, action == enforce.ActionBlock
		d.OnAction(v)
	}
	if d.Wait(t.Context()) == nil || d.Dropped() != 6 || len(d.Receipts()) != 0 {
		t.Fatal("unexpected admission or drop count", d.Dropped(), d.Receipts())
	}
}

func TestJournalRejectsEnforcementWithoutTTL(t *testing.T) {
	c, v := fixture(t)
	c.EnableApply = true
	r := Receipt{
		DecisionID: v.DecisionID, TenantRef: v.TenantRef, TargetRef: v.TargetRef, Scope: v.Scope,
		Adapter: "blockfile", Reversible: true, Action: enforce.ActionBlock, Operation: "apply", State: "pending",
	}
	r.ActionID = actionID(r)
	data, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(c.Journal, append(data, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	if d, err := Open(c); err == nil {
		d.Close()
		t.Fatal("accepted persistent operation without TTL")
	} else if !errors.Is(err, errJournal) {
		t.Fatal(err)
	}
}
