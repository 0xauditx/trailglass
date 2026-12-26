package live

import (
	"strconv"
	"testing"
	"time"

	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/store"
)

func TestCredentialD10Reservations(t *testing.T) {
	db := store.NewMemory(128)
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	})
	opts := Options{Mode: enforce.ModeEnforce, Timeout: time.Second, Budgets: db}
	c, peer := create(t, opts), create(t, opts)
	limits := c.Rules().Behaviors().ExfilBudget
	a := RequestFacts{Tenant: "tenant", CredentialRef: "cred_a", NetworkRef: "office", Method: "GET", RouteTemplate: "/api/items", IsChallengeEligible: true}
	b := a
	b.CredentialRef = "cred_b"
	moved := a
	moved.NetworkRef = "other"
	decide := func(co *Coordinator, r RequestFacts, action enforce.Action) Decision {
		t.Helper()
		d := co.Decide(t.Context(), r)
		if d.Degraded || d.Action != action || d.Scope != enforce.ScopeCredential || d.TargetRef != r.CredentialRef || action != enforce.ActionAllow && d.DetectorID != "D10" {
			t.Fatal("incorrect reservation decision", d)
		}
		return d
	}
	var reserved []ResponseFacts
	for range limits.MaxInflightPerScope {
		d := decide(c, a, enforce.ActionAllow)
		if d.ReservedCost == 0 {
			t.Fatal("missing reservation")
		}
		response := a.Response()
		response.ReservedCost, response.BudgetRouteKey, response.BudgetWindow = d.ReservedCost, d.BudgetRouteKey, d.BudgetWindow
		reserved = append(reserved, response)
	}
	decide(peer, moved, enforce.ActionChallenge)
	decide(peer, b, enforce.ActionAllow)
	reserved[0].RecordCount = limits.ChallengeRecords
	for _, response := range reserved {
		response.Status = 200
		c.Observe(response)
	}
	if c.Snapshot().Counters["store_errors"] != 0 {
		t.Fatal("settlement lost the original credential")
	}
	decide(peer, moved, enforce.ActionChallenge)
	moved.PoWPassed = true
	moved.PageSize = limits.BlockRecords - limits.ChallengeRecords + 1
	decide(peer, moved, enforce.ActionBlock)
	decide(peer, b, enforce.ActionAllow)
}

func TestCredentialBehaviorWindows(t *testing.T) {
	c := create(t, Options{Mode: enforce.ModeEnforce, Timeout: time.Second})
	a := RequestFacts{Tenant: "tenant", CredentialRef: "cred_a", NetworkRef: "office", IsChallengeEligible: true, MCPDetected: true, MCPToolCalls: 1}
	b := a
	b.CredentialRef = "cred_b"
	for range c.Rules().Behaviors().MCPGuard.ChallengeToolCalls - 1 {
		checkMCP(t, c, a, enforce.ActionAllow, "")
	}
	checkMCP(t, c, b, enforce.ActionAllow, "")
	a.NetworkRef = "other"
	checkMCP(t, c, a, enforce.ActionChallenge, enforce.MCPAbuseChallenge)
	a.MCPDetected, b.MCPDetected = false, false
	a.ToolFamily = "scanner_nuclei"
	b.ToolFamily = "browser_chrome"
	c.Decide(t.Context(), a)
	b.NetworkRef = a.NetworkRef
	if d := c.Decide(t.Context(), b); d.Action != enforce.ActionAllow {
		t.Fatal("tool families mixed across NAT", d)
	}
	a.NetworkRef, a.ToolFamily = "office", "browser_chrome"
	if d := c.Decide(t.Context(), a); d.DetectorID != "D09" || d.Action != enforce.ActionChallenge {
		t.Fatal("lost tool history", d)
	}
}

func TestCredentialHistoryNeverBecomesSession(t *testing.T) {
	c := create(t, Options{Mode: enforce.ModeEnforce, Timeout: time.Second})
	a := RequestFacts{Tenant: "tenant", CredentialRef: "cred_a", NetworkRef: "office", IsChallengeEligible: true}
	if a.engineRef() != "" {
		t.Fatal("credential promoted to engine session")
	}
	for i, group := range []string{"discovery", "config", "auth"} {
		v := a.Response()
		v.RequestID, v.RouteGroup, v.Status = strconv.Itoa(i), group, 404
		v.NetworkRef = "net_" + v.RequestID
		c.Observe(v)
	}
	if d := c.Decide(t.Context(), a); d.DetectorID != "D01" || d.Scope != enforce.ScopeCredential || d.Action != enforce.ActionChallenge {
		t.Fatal(d)
	}
	v := a.Response()
	v.TrustedViolation, v.PolicyViolationRef = true, "policy"
	c.Observe(v)
	if d := c.Decide(t.Context(), a); d.DetectorID != "D03" || d.Scope != enforce.ScopeCredential || d.Action != enforce.ActionBlock {
		t.Fatal(d)
	}
	snap := c.Snapshot()
	if len(snap.Findings) < 2 {
		t.Fatal("missing D01/D03 findings")
	}
	for _, f := range snap.Findings {
		if f.SessionRef != "" || f.EligibleForPolicy {
			t.Fatal("credential entered session policy")
		}
	}
	a.SessionRef = a.CredentialRef
	if d := c.Decide(t.Context(), a); d.Action != enforce.ActionAllow || d.Scope != enforce.ScopeSession || a.ScopeKey() != "session."+a.SessionRef {
		t.Fatal("credential contaminated session", d)
	}
}

func TestCredentialRestrictions(t *testing.T) {
	db := store.NewMemory(16)
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	})
	synced, err := store.NewSyncedBlocks(t.Context(), db, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := synced.Close(); err != nil {
			t.Error(err)
		}
	})
	var actions []Decision
	c := create(t, Options{Mode: enforce.ModeEnforce, Timeout: time.Second, SyncedBlocks: synced, NetworkRemediation: true, OnAction: func(d Decision) { actions = append(actions, d) }})
	r := RequestFacts{Tenant: "tenant", NetworkRef: "office", IsChallengeEligible: true}
	if !c.AddBlock(r.target(), time.Minute) {
		t.Fatal("fingerprint block failed")
	}
	r.CredentialRef = "cred_a"
	if d := c.Decide(t.Context(), r); d.Action != enforce.ActionAllow {
		t.Fatal("fingerprint leaked into credential", d)
	}
	if !c.AddAllowlist(r.target(), time.Minute) || !c.exempt(r) {
		t.Fatal("credential allowlist failed")
	}
	c.RemoveAllowlist(r.target())
	r.HoneyKeyValid = true
	r.HoneyKeyRef = "marker"
	actions = nil
	d := c.Decide(t.Context(), r)
	if d.Degraded || d.Action != enforce.ActionBlock || len(actions) != 1 || actions[0].Scope != enforce.ScopeCredential {
		t.Fatal("unexpected remediation", d, len(actions))
	}
	r.HoneyKeyValid = false
	r.NetworkRef = "moved"
	if d := c.Decide(t.Context(), r); d.Action != enforce.ActionBlock || d.Scope != enforce.ScopeCredential {
		t.Fatal("restriction lost", d)
	}
	if err := synced.Close(); err != nil {
		t.Fatal(err)
	}
	rows, err := db.List(t.Context())
	if err != nil || len(rows) != 2 {
		t.Fatal("missing stored blocks", err)
	}
	for _, row := range rows {
		if row.Target == r.target() && row.Kind == "block" {
			return
		}
	}
	t.Fatal("credential not stored in its own namespace")
}
