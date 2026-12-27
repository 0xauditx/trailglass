package console

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/live"
	"github.com/0xauditx/trailglass/internal/rules"
	"github.com/0xauditx/trailglass/internal/shield"
	embedded "github.com/0xauditx/trailglass/rules"
)

func incidentRules(t *testing.T, c *live.Coordinator) *rules.Snapshot {
	t.Helper()
	raw, err := embedded.Builtin.ReadFile("behaviors.json")
	if err != nil {
		t.Fatal(err)
	}
	data := strings.NewReplacer(
		`"d10_exfil_budget": {`, `"d10_exfil_budget": {"block_scope":"route",`,
		`"graphql_block_introspection": false`, `"graphql_block_introspection": true`,
	).Replace(string(raw))
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "behaviors.json"), []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	pack, err := rules.Load(dir)
	if err != nil || !c.SetRules(pack) || !c.SetMode(enforce.ModeEnforce) {
		t.Fatal(err)
	}
	return pack
}

func TestRouteAllowanceIncident(t *testing.T) {
	s, _ := newRoom(t, false)
	c := s.coord
	original := c.Rules()
	pack := incidentRules(t, c)
	edge, err := shield.NewEdge(shield.Config{Rules: pack, Tenant: "local", SessionCookie: "sid"}, c)
	if err != nil {
		t.Fatal(err)
	}
	request := func() *http.Request {
		r := httptest.NewRequest("GET", "/api/export", nil)
		r.AddCookie(&http.Cookie{Name: "sid", Value: "reader"})
		return r
	}
	f := edge.Facts(request())
	if f.SessionRef == "" {
		t.Fatal("missing session")
	}
	block := enforce.Target{Tenant: f.Tenant, Scope: enforce.Session, Ref: f.SessionRef}
	read := func(filter string) live.BudgetSnapshot {
		t.Helper()
		w := issue(s, localRequest("GET", "/api/live/budgets?filter="+filter, ""))
		var b live.BudgetSnapshot
		if w.Code != 200 || strings.Contains(w.Body.String(), f.SessionRef) || strings.Contains(w.Body.String(), "target_ref") || json.Unmarshal(w.Body.Bytes(), &b) != nil {
			t.Fatal("invalid or unsafe budget response", w.Code)
		}
		return b
	}
	command := func(method string, cmd operatorCommand, status int) operatorRecord {
		t.Helper()
		raw, err := json.Marshal(cmd)
		if err != nil {
			t.Fatal(err)
		}
		w := issue(s, localRequest(method, "/api/operator/route-allowances", string(raw)))
		if w.Code != status || strings.Contains(w.Body.String(), f.SessionRef) || strings.Contains(w.Body.String(), "target_ref") {
			t.Fatalf("unsafe response or status %d, want %d", w.Code, status)
		}
		var record operatorRecord
		if status == 200 && (json.Unmarshal(w.Body.Bytes(), &record) != nil || record.Revision != cmd.Revision+1 || record.AllowanceID == "" || record.Scope != enforce.Session) {
			t.Fatal("invalid audit entry")
		}
		return record
	}
	other, peer, tenant := f, f, f
	other.RouteTemplate += "/detail"
	peer.SessionRef = "other_session"
	tenant.Tenant = "other"
	for _, client := range []live.RequestFacts{f, other, peer, tenant} {
		r := client.Response()
		r.Status, r.RecordCount, r.BytesObserved = 200, 500, 1200
		c.Observe(r)
	}
	c.Snapshot()
	if b := read("limited"); len(b.Rows) != 3 || b.Rows[0].LimitState != "budget_reached" || !b.Rows[0].CanAllow {
		t.Fatal(b)
	}
	w := httptest.NewRecorder()
	if _, ok, _ := edge.AuthorizeWithRules(w, request(), 429, false); ok || w.Code != 429 || len(c.Snapshot().ActiveBlocks) != 0 {
		t.Fatal("expected route 429 without identity block", w.Code)
	}
	b := read("all")
	row := b.Rows[0]
	if row.LimitState != "limited" || row.RetryRemainingSeconds <= 0 || !row.CanAllow {
		t.Fatal(row)
	}
	cmd := operatorCommand{Revision: 1, RulesHash: b.RulesHash, RouteTemplate: row.RouteTemplate, ClientRef: row.ClientRef, TTLSeconds: 900, Reason: "incident_review"}
	bad := cmd
	bad.TargetRef = f.SessionRef
	command("POST", bad, 400)
	bad = cmd
	bad.RulesHash = "stale"
	command("POST", bad, 409)
	bad = cmd
	bad.ClientRef = "not_found"
	command("POST", bad, 404)
	for _, ttl := range []int{59, 86401} {
		bad = cmd
		bad.TTLSeconds = ttl
		command("POST", bad, 400)
	}
	for _, extra := range []string{"target_ref", "scope", "tenant_ref"} {
		payload, err := json.Marshal(cmd)
		if err != nil {
			t.Fatal(err)
		}
		body := strings.TrimSuffix(string(payload), "}") + `,"` + extra + `":""}`
		if w := issue(s, localRequest("POST", "/api/operator/route-allowances", body)); w.Code != 400 {
			t.Fatal(extra, w.Code)
		}
	}
	first := command("POST", cmd, 200)
	if first.Action != "route_allow" {
		t.Fatal(first.Action)
	}
	command("POST", cmd, 409)
	cmd.Revision = 2
	command("POST", cmd, 409)
	if _, err := c.RevokeRouteAllowance("other", first.AllowanceID); err != live.ErrAllowanceMissing {
		t.Fatal("cross-tenant revoke", err)
	}
	revoke := operatorCommand{Revision: 1, AllowanceID: first.AllowanceID}
	command("DELETE", revoke, 409)
	revoke.Revision = 2
	if record := command("DELETE", revoke, 200); record.Action != "route_allowance_revoke" {
		t.Fatal(record.Action)
	}
	cmd.Revision = 3
	current := command("POST", cmd, 200)
	if current.AllowanceID == first.AllowanceID {
		t.Fatal("reused ID")
	}
	revoke.Revision = 4
	command("DELETE", revoke, 404)
	w = httptest.NewRecorder()
	allowed, ok, pinned := edge.AuthorizeWithRules(w, request(), 429, false)
	if !ok || w.Code != 200 || allowed.BudgetRouteKey == nil {
		t.Fatal("legacy admission lost allowance", w.Code)
	}
	r := allowed.Response()
	r.Status, r.RecordCount, r.BytesObserved = 200, 900, 2200
	c.ObserveWithRules(r, pinned)
	view := s.view()
	if view.RouteAllowanceScope != "instance_local" || len(view.ActiveRouteAllowances) != 1 || view.ActiveRouteAllowances[0].AllowanceID != current.AllowanceID || view.Counters["route_allowance_hits"] != 1 || len(view.Audit) != 3 {
		t.Fatal("missing snapshot allowance or audit")
	}
	if raw, err := json.Marshal(view.ActiveRouteAllowances); err != nil || strings.Contains(string(raw), f.SessionRef) || strings.Contains(string(raw), "target_ref") {
		t.Fatal("unsafe allowance projection")
	}
	metrics := issue(s, localRequest("GET", "/metrics", "")).Body.String()
	if !strings.Contains(metrics, "trailglass_live_route_allowance_hits_total 1\n") || !strings.Contains(metrics, "trailglass_live_active_route_allowances 1\n") {
		t.Fatal("missing metrics")
	}
	if b := read("allowed"); len(b.Rows) != 1 || b.Rows[0].RecordsObserved != 1400 || b.Rows[0].BytesObserved != 3400 || b.Rows[0].LimitState != "temporarily_allowed" || b.Rows[0].CanAllow {
		t.Fatal(b)
	}
	if b := read("limited"); len(b.Rows) != 2 {
		t.Fatal(b)
	}
	for _, client := range []live.RequestFacts{other, peer, tenant} {
		if a := c.Admit(t.Context(), client); a.Budget.Kind != live.BudgetRecords || a.Decision.Action != enforce.ActionBlock || a.Decision.RouteAllowanceID != "" {
			t.Fatal("allowance escaped its exact key")
		}
	}
	for _, test := range []struct {
		detector string
		set      func(*live.RequestFacts)
	}{
		{"D11", func(f *live.RequestFacts) { f.MCPDetected = true; f.MCPBatchSize = 10000 }},
		{"D10", func(f *live.RequestFacts) { f.GraphQLAliases = 1000 }},
		{"D10", func(f *live.RequestFacts) { f.GraphQLIntrospection = true }},
	} {
		client := f
		test.set(&client)
		d := c.Admit(t.Context(), client).Decision
		if d.Action != enforce.ActionBlock || d.DetectorID != test.detector || d.BudgetScope != "" || d.ExemptionID != "" || d.RouteAllowanceID != current.AllowanceID {
			t.Fatal("hard policy lost", test.detector)
		}
		if row := read("allowed").Rows[0]; row.LastDecision.Action != enforce.ActionBlock || row.AllowanceID != current.AllowanceID {
			t.Fatal("lost concurrent denial")
		}
		c.RemoveBlock(block)
	}
	if !c.AddBlock(block, time.Minute) || c.Admit(t.Context(), f).Decision.Action != enforce.ActionBlock {
		t.Fatal("identity block lost")
	}
	if !c.SetRules(original) {
		t.Fatal("reload")
	}
	if b := read("allowed"); len(b.Rows) != 1 || !b.Rows[0].NoRecentObservations || b.Rows[0].LimitState == "temporarily_allowed" {
		t.Fatal(b)
	}
	if !c.SetRules(pack) {
		t.Fatal("reload")
	}
	if b := read("allowed"); len(b.Rows) != 1 || !b.Rows[0].NoRecentObservations || b.Rows[0].LimitState != "temporarily_allowed" {
		t.Fatal(b)
	}
	revoke.AllowanceID = current.AllowanceID
	command("DELETE", revoke, 200)
	if len(read("allowed").Rows) != 0 || len(c.Snapshot().ActiveBlocks) != 1 {
		t.Fatal("revoke removed a block or retained allowance")
	}
	c.RemoveBlock(block)
	if a := c.Admit(t.Context(), f); a.Budget.Kind != live.BudgetRecords {
		t.Fatal("route enforcement did not resume")
	}
}

func TestRouteAllowanceOperatorCapacity(t *testing.T) {
	s, _ := newRoom(t, false)
	c := s.coord
	incidentRules(t, c)
	const path = "/api/operator/route-allowances"
	var first string
	for batch := range 5 {
		n := 64
		if batch == 4 {
			n = 1
		}
		for i := range n {
			c.Observe(live.ResponseFacts{Tenant: "local", SessionRef: "reader_" + strconv.Itoa(batch*64+i), RouteTemplate: "/api/export", Status: 200, RecordCount: 500})
		}
		c.Snapshot()
		b := c.FilteredBudgets("local", "limited")
		if len(b.Rows) != n {
			t.Fatal(batch, len(b.Rows))
		}
		for i, r := range b.Rows {
			p, err := json.Marshal(operatorCommand{Revision: uint64(batch*64 + i + 1), RulesHash: b.RulesHash, ClientRef: r.ClientRef, RouteTemplate: r.RouteTemplate, TTLSeconds: 60, Reason: "incident"})
			if err != nil {
				t.Fatal(err)
			}
			w := issue(s, localRequest("POST", path, string(p)))
			if batch == 4 {
				if w.Code != 503 {
					t.Fatal("full store", w.Code)
				}
				continue
			}
			var record operatorRecord
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &record) != nil {
				t.Fatal(w.Code)
			}
			if first == "" {
				first = record.AllowanceID
			}
		}
	}
	w := issue(s, localRequest("GET", "/api/live/budgets?filter=allowed", ""))
	var b live.BudgetSnapshot
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &b) != nil || len(b.Rows) != 256 || b.Limited || !strings.Contains(w.Body.String(), first) {
		t.Fatal("lost active allowances")
	}
	if w := issue(s, localRequest("DELETE", path, `{"revision":257,"allowance_id":"`+first+`"}`)); w.Code != 200 {
		t.Fatal(w.Code)
	}
}
