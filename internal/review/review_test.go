package review

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/0xauditx/trailglass/internal/budget"
	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/history"
	"github.com/0xauditx/trailglass/internal/rules"
	embedded "github.com/0xauditx/trailglass/rules"
)

func capture(t *testing.T, fn func(*history.Writer, *rules.Snapshot)) string {
	t.Helper()
	pack, err := rules.Load("")
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "history")
	w, err := history.Open(history.Options{Dir: dir, Rules: pack, Mode: enforce.ModeShadow, PlanTTL: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := w.Close(); err != nil {
			t.Error(err)
		}
	}()
	fn(w, pack)
	return dir
}

func TestReviewUnmappedIndependentAndRawFacts(t *testing.T) {
	dir := capture(t, func(w *history.Writer, pack *rules.Snapshot) {
		client := enforce.Target{Tenant: "t", Scope: enforce.Session, Ref: "client"}
		for i, route := range []string{"/api/one", "/api/two", "/api/one", "/api/two"} {
			id := strconv.Itoa(i)
			// Deliberately mislabel the recorded outcome. Only fact-based simulation
			// should decide whether to charge the corresponding response.
			d := enforce.DecisionRecord{Mode: enforce.ModeShadow, Action: enforce.ActionAllow, Outcome: "would_route_limit"}
			if i == 0 {
				d.Action = enforce.ActionBlock
			}
			f := budget.Facts{Method: "GET", API: true, Eligible: true, PoWPassed: i == 3}
			w.Admit(id, client, route, f, false, true, pack, d)
			w.Reserve(id, false, d)
			n := 250
			if i == 2 {
				n = 1000
			}
			w.Settle(id, n, false)
			w.Observe(id, history.Response{Records: n, Bytes: int64(n), Status: 200})
		}
	})
	report, err := Run(Options{History: dir})
	if err != nil || !report.Coverage.Complete || report.Coverage.Unmapped != 4 || report.Baseline.Allowed != 3 ||
		report.Baseline.Challenged != 1 || report.Baseline.Records != 750 || report.Observed.Records != 1750 {
		t.Fatal(report, err)
	}
	if len(report.Routes) != 2 || report.Routes[0].RouteID >= report.Routes[1].RouteID {
		t.Fatal("unmapped routes merged or unordered", report.Routes)
	}
	for _, r := range report.Routes {
		if r.RouteTemplate != history.Unmapped || r.MappingSource != history.Unmapped || r.ObservedRequests != 2 || r.Candidate != nil {
			t.Fatal(r)
		}
	}
}

func TestNewDenialOnSecondRoute(t *testing.T) {
	policy := func(block int) *rules.Snapshot {
		t.Helper()
		raw, err := embedded.Builtin.ReadFile("behaviors.json")
		if err != nil {
			t.Fatal(err)
		}
		data := strings.NewReplacer(
			`"d10_exfil_budget": {`, `"d10_exfil_budget": {"block_scope":"route","api_warning":"observe",`,
			`"challenge_records": 250`, `"challenge_records": 1`,
			`"block_records": 500`, fmt.Sprintf(`"block_records": %d`, block),
		).Replace(string(raw))
		dir := t.TempDir()
		if err = os.WriteFile(filepath.Join(dir, "behaviors.json"), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		pack, err := rules.Load(dir)
		if err != nil {
			t.Fatal(err)
		}
		return pack
	}
	base, candidate := policy(4), policy(2)
	dir := filepath.Join(t.TempDir(), "history")
	w, err := history.Open(history.Options{Dir: dir, Rules: base, Mode: enforce.ModeShadow,
		PlanTTL: time.Minute, Templates: []string{"/api/customers", "/api/orders"}})
	if err != nil {
		t.Fatal(err)
	}
	client := enforce.Target{Tenant: "test", Scope: enforce.ScopeCredential, Ref: "K"}
	d := enforce.DecisionRecord{Mode: enforce.ModeShadow, Action: enforce.ActionAllow}
	for i, route := range []string{"/api/customers", "/api/customers", "/api/orders", "/api/orders", "/api/orders"} {
		id := strconv.Itoa(i)
		n := []int{4, 1, 2, 1, 1}[i]
		w.Admit(id, client, route, budget.Facts{Method: "GET", API: true, Eligible: true}, false, true, base, d)
		w.Reserve(id, true, d)
		w.Settle(id, n, true)
		w.Observe(id, history.Response{Status: 200, Records: n, Bytes: int64(n * 10)})
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	r, err := Run(Options{History: dir, Candidate: candidate})
	if err != nil || !r.Coverage.Complete || len(r.Routes) != 2 || r.NewlyDeniedIdentities != 0 || r.NewlyDeniedRouteIdentities != 1 {
		t.Fatal(r, err)
	}
	orders, customers := r.Routes[0], r.Routes[1]
	if orders.RouteTemplate != "/api/orders" || orders.MappingSource != history.Template || orders.ObservedRequests != 3 ||
		orders.Baseline.Allowed != 3 || orders.Baseline.RouteLimited != 0 || orders.Candidate.RouteLimited != 2 ||
		orders.Candidate.AffectedIdentities != 1 || orders.NewlyDeniedIdentities != 1 || orders.Candidate.Records != 2 ||
		customers.RouteTemplate != "/api/customers" || customers.Baseline.RouteLimited != 1 ||
		customers.Candidate.RouteLimited != 1 || customers.NewlyDeniedIdentities != 0 {
		t.Fatal(r.Routes)
	}
	reverse, err := Run(Options{History: dir, Base: candidate, Candidate: base})
	if err != nil || reverse.NewlyDeniedRouteIdentities != 0 || reverse.Routes[0].RouteID != orders.RouteID ||
		reverse.Routes[0].AdditionalRecords != 2 || reverse.Routes[0].AdditionalBytes != 20 || reverse.Routes[1].AdditionalRecords != 0 {
		t.Fatal(reverse, err)
	}
}

func TestReviewIncompleteCoverage(t *testing.T) {
	for _, reason := range []string{"missing_responses", "dropped_events", "partial_inspection"} {
		t.Run(reason, func(t *testing.T) {
			dir := capture(t, func(w *history.Writer, pack *rules.Snapshot) {
				w.Admit("id", enforce.Target{Tenant: "t", Scope: enforce.Session, Ref: "s"}, "/items", budget.Facts{Method: "GET"}, false, false, pack, enforce.DecisionRecord{Mode: enforce.ModeShadow, Action: enforce.ActionAllow})
				if reason == "dropped_events" {
					w.Drop()
				}
				if reason != "missing_responses" {
					w.Observe("id", history.Response{Status: 200, Truncated: reason == "partial_inspection"})
				}
			})
			report, err := Run(Options{History: dir})
			if err != nil || report.Coverage.Complete || !slices.Equal(report.Coverage.Reasons, []string{reason}) {
				t.Fatal(report, err)
			}
		})
	}
}

func TestReviewNewPrefixRequiresMapping(t *testing.T) {
	dir := capture(t, func(w *history.Writer, pack *rules.Snapshot) {
		w.Admit("id", enforce.Target{Tenant: "t", Scope: enforce.Session, Ref: "s"}, "/api/private", budget.Facts{Method: "GET", PageSize: 4}, false, false, pack, enforce.DecisionRecord{Mode: enforce.ModeShadow, Action: enforce.ActionAllow})
		w.Observe("id", history.Response{Status: 200, Records: 4})
	})
	b, err := embedded.Builtin.ReadFile("behaviors.json")
	if err != nil {
		t.Fatal(err)
	}
	rulesDir := t.TempDir()
	raw := strings.NewReplacer(`"route_overrides": []`, `"route_overrides":[{"path_prefix":"/api/","challenge_records":1,"block_records":2,"challenge_pages":5,"block_pages":6}]`,
		`"d10_exfil_budget": {`, `"d10_exfil_budget":{"block_scope":"route",`).Replace(string(b))
	if err = os.WriteFile(filepath.Join(rulesDir, "behaviors.json"), []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	pack, err := rules.Load(rulesDir)
	if err != nil {
		t.Fatal(err)
	}
	o := Options{History: dir, Candidate: pack}
	r, err := Run(o)
	if err != nil || r.Coverage.Complete || !slices.Contains(r.Coverage.Reasons, "unresolved_route_override") {
		t.Fatal(r, err)
	}
	b, err = os.ReadFile(filepath.Join(dir, "routes.json"))
	var m history.Manifest
	if err != nil || json.Unmarshal(b, &m) != nil || len(m.Routes) != 1 {
		t.Fatal("missing manifest")
	}
	for key := range m.Routes {
		m.Routes[key] = history.Mapping{Route: "/api/{name}", Source: history.Template}
	}
	o.Routes = filepath.Join(t.TempDir(), "routes.json")
	data, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(o.Routes, data, 0600); err != nil {
		t.Fatal(err)
	}
	r, err = Run(o)
	if err != nil || !r.Coverage.Complete || r.Candidate.RouteLimited != 1 || r.Candidate.Records != 0 {
		t.Fatal(r, err)
	}
	if err = os.WriteFile(o.Routes, []byte(`{"schema_version":"1.0","routes":{},"routes":{}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = Run(o); !errors.Is(err, history.ErrInvalid) {
		t.Fatal("duplicate field accepted")
	}
}

func TestPairRegression(t *testing.T) {
	limited := Outcome{Action: enforce.ActionBlock, RouteLimited: true}
	blocked := Outcome{Action: enforce.ActionBlock}
	cross := Outcome{Action: enforce.ActionBlock, CrossRoute: true}
	challenge := Outcome{Action: enforce.ActionChallenge}
	for _, tc := range []struct {
		name          string
		before, after Outcome
		want          DenialRegression
	}{
		{"429 to 403", limited, blocked, DenialRegression{IncreasedIdentityBlocks: 1, RegressedPairs: 1}},
		{"403 to 429", blocked, limited, DenialRegression{}},
		{"wider identity block", blocked, cross, DenialRegression{IncreasedCrossRouteDenials: 1, RegressedPairs: 1}},
		{"challenge only", Outcome{Action: enforce.ActionAllow}, challenge, DenialRegression{}},
		{"all dimensions", challenge, cross, DenialRegression{NetDenials: 1, IncreasedDenials: 1, IncreasedIdentityBlocks: 1, IncreasedCrossRouteDenials: 1, RegressedPairs: 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base, candidate := tally{impact: &Impact{}}, tally{impact: &Impact{}}
			base.count("a", tc.before)
			candidate.count("a", tc.after)
			candidate.count("a", challenge)
			if got := candidate.regression(&base); got != tc.want || candidate.impact.AffectedIdentities != 1 || candidate.newlyDenied(&base) != tc.want.IncreasedDenials {
				t.Fatal(got, candidate.impact, candidate.newlyDenied(&base))
			}
		})
	}
	base, candidate := tally{impact: &Impact{}}, tally{impact: &Impact{}}
	for _, client := range []string{"a", "b"} {
		base.count(client, limited)
		candidate.count(client, limited)
	}
	for range 20 {
		base.count("a", limited)
		candidate.count("b", limited)
	}
	if got := candidate.regression(&base); got != (DenialRegression{IncreasedDenials: 20, RegressedPairs: 1}) || candidate.newlyDenied(&base) != 0 {
		t.Fatal(got)
	}
}
