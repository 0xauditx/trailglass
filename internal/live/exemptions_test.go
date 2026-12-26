package live

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/store"
)

func TestExemptionDecisionAudit(t *testing.T) {
	c := create(t, Options{Mode: enforce.ModeEnforce, Timeout: time.Second})
	for _, tc := range []struct {
		id        string
		detectors []string
		want      string
	}{
		{"ci-export", []string{"D07"}, "ci-export"},
		{"ci-export", nil, ""},
		{"", []string{"D07"}, ""},
		{"192.0.2.1", []string{"D07"}, ""},
		{"Bearer_private", []string{"D07"}, ""},
	} {
		r := RequestFacts{Tenant: "test", SessionRef: "client", HeaderMismatch: true, ExemptionID: tc.id, ExemptDetectors: tc.detectors}
		d := c.Decide(t.Context(), r)
		raw, err := json.Marshal(d)
		if err != nil {
			t.Fatal(err)
		}
		if d.Degraded || d.ExemptionID != tc.want || strings.Contains(string(raw), `"exemption_id"`) != (tc.want != "") {
			t.Fatalf("unexpected audit for %q: %s", tc.id, raw)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if d := c.Decide(ctx, RequestFacts{Tenant: "test", ExemptionID: "job", ExemptDetectors: []string{"D07"}}); !d.Degraded || d.ExemptionID != "" {
		t.Fatal("fallback claimed an exemption", d)
	}
}

func TestExemptionProtectedDecisions(t *testing.T) {
	c := create(t, Options{Mode: enforce.ModeEnforce, Timeout: time.Second})
	// Even a manually constructed list cannot bypass protected detectors.
	r := RequestFacts{Tenant: "test", SessionRef: "existing", ExemptionID: "job", ExemptDetectors: []string{"D01", "D02", "D03", "D05", "D06", "D07", "D08", "D09", "D10", "D11"}}
	if !c.block(r.target(), time.Minute, enforce.ExfilBlock) {
		t.Fatal("install existing block")
	}
	check := func(detector string, action enforce.Action) {
		t.Helper()
		if d := c.Decide(t.Context(), r); d.Degraded || d.Action != action || d.DetectorID != detector || d.ExemptionID != "" {
			t.Fatalf("expected %s %s: %+v", detector, action, d)
		}
	}
	check("D10", enforce.ActionBlock)
	r.SessionRef = "manual"
	if !c.AddBlock(r.target(), time.Minute) {
		t.Fatal("install manual block")
	}
	check("", enforce.ActionBlock)
	r.SessionRef, r.HoneyKeyValid, r.HoneyKeyRef = "honey", true, "fixture"
	check("D06", enforce.ActionBlock)
	r.SessionRef, r.HoneyKeyValid, r.IsDecoyRoute = "decoy", false, true
	check("D06", enforce.ActionDecoyIsolate)
	r.SessionRef, r.IsDecoyRoute = "violation", false
	resp := r.Response()
	resp.TrustedViolation, resp.PolicyViolationRef = true, "policy"
	c.Observe(resp)
	check("D03", enforce.ActionBlock)
	// Shadow mode keeps D03 as a signal instead of installing a block.
	c.SetMode(enforce.ModeShadow)
	r.SessionRef, resp.SessionRef = "shadow", "shadow"
	c.Observe(resp)
	check("D03", enforce.ActionAllow)
}

func TestExemptionIndependentDetectors(t *testing.T) {
	db := store.NewMemory(16)
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	})
	c := create(t, Options{Mode: enforce.ModeEnforce, Budgets: db, Timeout: time.Second})
	r := RequestFacts{Tenant: "test", SessionRef: "client", ExemptionID: "job", Method: "POST", RouteTemplate: "/api/graphql", PageSize: 501, GraphQLAliases: 31, MCPDetected: true, MCPBatchSize: 21, HeaderMismatch: true}
	r.ExemptDetectors = []string{"D10", "D07"}
	checkMCP(t, c, r, enforce.ActionBlock, enforce.MCPBatchBlock)
	r.ExemptDetectors = []string{"D10", "D11", "D07", "D08", "D05"}
	if d := c.Decide(t.Context(), r); d.Degraded || d.Action != enforce.ActionAllow || d.ReservedCost != 0 || len(d.ReasonCodes) > 0 || d.ExemptionID != "job" {
		t.Fatal(d)
	}
	for i := 1; i <= 41; i++ {
		resp := r.Response()
		resp.Status, resp.RecordCount, resp.PathHash, resp.ObjectID = 403, 501, uint64(i), fmt.Sprint(i)
		c.Observe(resp)
	}
	if snap := c.Snapshot(); len(snap.ActiveBlocks) != 0 || snap.Counters["observation_drops"] != 0 {
		t.Fatal("exempt response produced a block or was dropped")
	}
	r.ExemptDetectors = []string{"D11", "D07"}
	d := c.Decide(t.Context(), r)
	if d.DetectorID != "D10" || d.Action != enforce.ActionBlock {
		t.Fatal(d)
	}
	r.ExemptDetectors = []string{"D10"}
	if d := c.Decide(t.Context(), r); d.DetectorID != "D10" || d.Action != enforce.ActionBlock {
		t.Fatal("active D10 bypassed")
	}
}

func TestExemptionHistory(t *testing.T) {
	c := create(t, Options{Mode: enforce.ModeEnforce, Timeout: time.Second})
	r := RequestFacts{Tenant: "test", SessionRef: "client", NetworkRef: "net", ExemptionID: "job", ExemptDetectors: []string{"D01", "D02", "D07", "D09"}, IsChallengeEligible: true}
	for _, group := range []string{"discovery", "config", "auth"} {
		resp := r.Response()
		resp.Status, resp.RouteGroup = 404, group
		c.Observe(resp)
	}
	r.ToolFamily = "scanner_test"
	r.HeaderMismatch, r.MarkerValid, r.MarkerRef = true, true, "fixture"
	if d := c.Decide(t.Context(), r); d.DetectorID != "" || len(d.ReasonCodes) > 0 {
		t.Fatal(d)
	}
	r.ExemptDetectors = nil
	r.ToolFamily = "browser_test"
	r.HeaderMismatch, r.MarkerValid = false, false
	if d := c.Decide(t.Context(), r); d.DetectorID != "" {
		t.Fatal("exempt activity counted", d)
	}
	r.ToolFamily = "scanner_test"
	if d := c.Decide(t.Context(), r); d.DetectorID != "D09" {
		t.Fatal(d)
	}
}

func TestMCPResourceWindow(t *testing.T) {
	c := create(t, Options{Mode: enforce.ModeEnforce, Timeout: time.Second})
	r := mcpRequest(t, c, "reader", `{"jsonrpc":"2.0","method":"resources/read"}`)
	r.MCPSessionRef = "transport"
	r.MCPResourceReads = 19
	checkMCP(t, c, r, enforce.ActionAllow, "")
	r.MCPResourceReads = 1
	checkMCP(t, c, r, enforce.ActionChallenge, enforce.MCPAbuseChallenge)
	r.MCPResourceReads = 20
	checkMCP(t, c, r, enforce.ActionBlock, enforce.MCPToolBudgetBlock)
	r.SessionRef = "different"
	r.MCPResourceReads = 1
	checkMCP(t, c, r, enforce.ActionAllow, "")
	r.SessionRef = ""
	r.NetworkRef = "fixed"
	r.MCPResourceReads = 19
	checkMCP(t, c, r, enforce.ActionAllow, "")
	r.MCPSessionRef = "rotated"
	r.MCPResourceReads = 1
	checkMCP(t, c, r, enforce.ActionChallenge, enforce.MCPAbuseChallenge)
	if len(c.Snapshot().ActiveBlocks) != 0 {
		t.Fatal("persistent D11 block")
	}
}
