package live

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/remediate"
)

func TestLiveActionDispatch(t *testing.T) {
	type alert struct{ Detector, Action, Lifecycle string }
	delivered := make(chan alert, 4)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var msg alert
		if json.NewDecoder(r.Body).Decode(&msg) != nil {
			t.Error("invalid alert")
			return
		}
		select {
		case delivered <- msg:
		default:
			t.Error("extra alert")
		}
	}))
	defer server.Close()
	dir := t.TempDir()
	dispatcher, err := remediate.Open(remediate.Config{
		EnableApply: true, Journal: filepath.Join(dir, "journal"),
		Notify:    []remediate.NotifyConfig{{Kind: "generic", URL: server.URL}},
		Blockfile: &remediate.BlockfileConfig{Path: filepath.Join(dir, "list"), Tenant: "test", Scope: enforce.Session, Format: "json"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := dispatcher.Close(); err != nil {
			t.Error(err)
		}
	}()
	c := create(t, Options{Mode: enforce.ModeEnforce, Timeout: time.Second, OnAction: dispatcher.OnAction})
	defer c.Close()
	check := func(r RequestFacts, want alert) {
		t.Helper()
		d := c.Decide(t.Context(), r)
		if d.Degraded || d.DetectorID != want.Detector || string(d.Action) != want.Action || d.TenantRef != r.Tenant || d.TargetRef != r.SessionRef {
			t.Fatalf("decision %+v, want %+v", d, want)
		}
		if want.Lifecycle == "persistent" {
			if !d.ExpiresAt.After(time.Now()) {
				t.Fatal("missing restriction TTL", d)
			}
		} else if !d.ExpiresAt.IsZero() {
			t.Fatal("unexpected restriction TTL", d)
		}
		if err := dispatcher.Wait(t.Context()); err != nil || dispatcher.Dropped() != 0 {
			t.Fatalf("wait=%v dropped=%d", err, dispatcher.Dropped())
		}
		if len(delivered) != 1 {
			t.Fatalf("%s: got %d alerts", want.Detector, len(delivered))
		}
		if got := <-delivered; got != want {
			t.Fatalf("alert %+v, want %+v", got, want)
		}
	}
	for i := 1; i < 40; i++ {
		c.Observe(ResponseFacts{Tenant: "test", SessionRef: "paths", PathHash: uint64(i), Status: 404})
	}
	check(RequestFacts{Tenant: "test", SessionRef: "paths", PathHash: 40}, alert{"D08", "block", "persistent"})
	tools := RequestFacts{Tenant: "test", SessionRef: "tools", NetworkRef: "net", ToolFamily: "browser_chrome", IsChallengeEligible: true}
	c.Decide(t.Context(), tools)
	tools.ToolFamily = "scanner_nuclei"
	if d := c.Decide(t.Context(), tools); d.Degraded || d.DetectorID != "D09" || d.Action != enforce.ActionChallenge {
		t.Fatalf("unexpected D09 challenge decision: %+v", d)
	}
	if err := dispatcher.Wait(t.Context()); err != nil || dispatcher.Dropped() != 0 || len(delivered) != 0 {
		t.Fatalf("D09 challenge should not trigger block webhook: err=%v dropped=%d alerts=%d", err, dispatcher.Dropped(), len(delivered))
	}
	check(RequestFacts{Tenant: "test", SessionRef: "graphql", GraphQLAliases: 31}, alert{"D10", "block", "persistent"})

	// A prior D01 signal has its own expiry. D11 must not inherit it.
	for _, group := range []string{"discovery", "config", "auth"} {
		c.Observe(ResponseFacts{Tenant: "test", SessionRef: "rpc", Status: 404, RouteGroup: group})
	}
	if d := c.Decide(t.Context(), RequestFacts{Tenant: "test", SessionRef: "rpc"}); d.DetectorID != "D01" {
		t.Fatal("missing prior signal", d)
	}
	const ping = `{"jsonrpc":"2.0","method":"ping"}`
	check(mcpRequest(t, c, "rpc", "["+strings.Repeat(ping+",", 20)+ping+"]"), alert{"D11", "block", "single_request"})
	if len(c.Snapshot().ActiveBlocks) != 2 {
		t.Fatal("unexpected live restrictions")
	}
	applied := map[string]bool{}
	for _, r := range dispatcher.Receipts() {
		if r.Adapter == "blockfile" && r.State == "applied" {
			applied[r.DetectorID] = true
		}
	}
	if len(applied) != 2 || !applied["D08"] || !applied["D10"] {
		t.Fatal("unexpected persistent actions", applied)
	}
}
