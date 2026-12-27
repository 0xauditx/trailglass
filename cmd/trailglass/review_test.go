package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/0xauditx/trailglass/internal/budget"
	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/history"
	"github.com/0xauditx/trailglass/internal/live"
	"github.com/0xauditx/trailglass/internal/review"
	"github.com/0xauditx/trailglass/internal/rules"
)

func TestPolicyReviewMarkdown(t *testing.T) {
	const route = "/api/a|b/`x`/[u_v]*<em>&~"
	const escaped = "/api/a\\|b/\\`x\\`/\\[u\\_v\\]\\*&lt;em&gt;&amp;\\~"
	pack, err := rules.Load("")
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "history")
	w, err := history.Open(history.Options{Dir: dir, Rules: pack, Mode: enforce.ModeShadow, PlanTTL: time.Minute, Templates: []string{route}})
	if err != nil {
		t.Fatal(err)
	}
	client := enforce.Target{Tenant: "tenant", Scope: enforce.Session, Ref: "sample"}
	for _, id := range []string{"first", "second"} {
		w.Admit(id, client, route, budget.Facts{Method: "GET", API: true}, false, false, pack,
			enforce.DecisionRecord{Mode: enforce.ModeShadow, Action: enforce.ActionAllow})
		w.Observe(id, history.Response{Status: 200, Records: 2, Bytes: 100})
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	args := []string{"policy", "review", "--history", dir, "--markdown"}
	if out, diag := runCLI(t, 2, append(args, "--json")...); out != "" || !strings.Contains(diag, invalid.Error()) {
		t.Fatalf("conflicting formats: %q %q", out, diag)
	}
	baseline, _ := runCLI(t, 0, args...)
	if !strings.Contains(baseline, "| Metric | Baseline |\n") || !strings.Contains(baseline, "Baseline only.") ||
		!strings.Contains(baseline, "No denials or changes.") || !strings.Contains(baseline, "No gates requested.") {
		t.Fatal(baseline)
	}

	doc := embeddedPolicy(t)
	d10 := doc["d10_exfil_budget"].(map[string]any)
	d10["block_scope"] = "route"
	d10["route_overrides"] = []rules.RouteOverride{{PathPrefix: route, Limits: rules.Limits{
		ChallengeRecords: 1, BlockRecords: 2, ChallengePages: 3, BlockPages: 4,
	}}}
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	candidate := t.TempDir()
	if err := os.WriteFile(filepath.Join(candidate, "behaviors.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	args = append(args, "--candidate-dir", candidate, "--fail-on-new-route-denial", "--fail-on-denial-regression", "--require-complete")
	out, diag := runCLI(t, 3, args...)
	if !strings.Contains(diag, assertion.Error()) || strings.Contains(out, route) {
		t.Fatalf("unexpected report or diagnostic: %s\n%s", out, diag)
	}
	remaining := out
	for _, want := range []string{
		"## Trailglass Policy Review Summary\n\n",
		"**Observed traffic** · 2 requests · 2 responses · 4 records · 200 bytes",
		"### Enforce Impact\n\n| Metric | Baseline | Candidate |\n| --- | ---: | ---: |",
		"| Allowed | 2 | 1 |", "| Route limited | 0 | 1 |", "| Identity blocked | 0 | 0 |",
		"| Budget reached (observations) | 0 | 1 |", "| Records permitted | 4 | 2 |", "| Bytes permitted | 200 | 100 |",
		"### Affected Routes\n\n| Route | Baseline denials | Candidate denials | Newly denied identities | Extra records |",
		"| " + escaped + " | 0 | 1 | 1 | 0 |",
		"### Denial regression", "Regressed routes", "| " + escaped + " | 1 | 1 | 0 | 0 | 1 |",
		"### Policy Changes", "- `block_scope` changed from `identity` to `route`",
		"- `route_override` changed from `false` to `true` on " + escaped,
		"### Exposure Trade-off", "Newly blocked route/identity pairs · 1", "Additional records permitted · 0",
		"### Coverage & Gate Verification", "**Complete coverage.**", "0 dropped events · 0 unmapped requests · 0 missing responses",
		"- `--fail-on-new-route-denial` · **Failed**", "- `--fail-on-denial-regression` · **Failed**", "- `--require-complete` · **Passed**",
		"_Dry run only. No policy or live state changed._\n",
	} {
		var ok bool
		if _, remaining, ok = strings.Cut(remaining, want); !ok {
			t.Fatalf("missing or out of order %q in:\n%s", want, out)
		}
	}
	file := filepath.Join(t.TempDir(), "summary.md")
	if stdout, _ := runCLI(t, 3, append(args, "--output", file)...); stdout != "" {
		t.Fatal("file report also written to stdout")
	}
	if got, err := os.ReadFile(file); err != nil || string(got) != out {
		t.Fatal("file report differs from stdout", err)
	}
	runCLI(t, 1, append(args, "--output", file)...)
}

func TestReviewMarkdownRouteLimitAndCoverage(t *testing.T) {
	r := review.Report{Candidate: &review.Impact{}, Coverage: review.Coverage{Dropped: 2, Reasons: []string{"dropped_events", "unresolved_route_override"}}}
	r.Routes = append(r.Routes, review.RouteImpact{RouteTemplate: "/unchanged", Candidate: &review.Impact{}})
	for i := range 11 {
		r.Routes = append(r.Routes, review.RouteImpact{RouteTemplate: fmt.Sprintf("/orders/%02d", i), Candidate: &review.Impact{Warnings: 1}})
	}
	out := reviewMarkdown(r, []reviewGate{{"--require-complete", true, true}})
	if strings.Count(out, "/orders/") != 10 || strings.Contains(out, "/orders/10") || strings.Contains(out, "/unchanged") {
		t.Fatal(out)
	}
	for _, want := range []string{"`--json`", "No D10 changes.", "**Incomplete coverage.**", "2 dropped events", "unresolved route override", "`--routes`", "`--require-complete` · **Failed**"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestReviewTemporaryRouteAllowance(t *testing.T) {
	doc := embeddedPolicy(t)
	doc["d10_exfil_budget"].(map[string]any)["block_scope"] = "route"
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	cfg := t.TempDir()
	if err := os.WriteFile(filepath.Join(cfg, "behaviors.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	pack, err := rules.Load(cfg)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "history")
	w, err := history.Open(history.Options{Dir: dir, Rules: pack, Mode: enforce.ModeEnforce, PlanTTL: time.Minute, Templates: []string{"/api/export"}})
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	c, err := live.New(live.Options{Rules: pack, Mode: enforce.ModeEnforce, History: w, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.EnableBudgetView()
	f := live.RequestFacts{Tenant: "tenant", SessionRef: "reader", Method: "GET", RouteTemplate: "/api/export"}
	for i := range 3 {
		f.RequestID = fmt.Sprintf("request_%d", i)
		a := c.Admit(t.Context(), f)
		if a.Decision.Action != enforce.ActionAllow {
			t.Fatal("unexpected denial")
		}
		r := f.Response()
		r.Status, r.RecordCount, r.BytesObserved = 200, 500, 1024
		c.ObserveAdmission(a, r)
		if i == 0 {
			c.Snapshot()
			b := c.Budgets()
			if len(b.Rows) != 1 {
				t.Fatal(b)
			}
			if _, err := c.CreateRouteAllowance(f.Tenant, b.RulesHash, b.Rows[0].ClientRef, f.RouteTemplate, "incident_review", time.Minute); err != nil {
				t.Fatal(err)
			}
		}
	}
	c.Close()
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	count := 0
	err = history.Read(dir, "", func(h history.Header) {
		if h.Version != "1.0" {
			t.Error(h.Version)
		}
	}, func(e history.Event) error {
		if e.Request != nil {
			raw, err := json.Marshal(e.Request)
			if err != nil {
				return err
			}
			if strings.Contains(string(raw), "route_allowance_applied") != (count > 0) || e.Request.RouteAllowanceApplied != (count > 0) || e.Request.Exempt {
				t.Error("wrong allowance history flag")
			}
			count++
		}
		return nil
	})
	if err != nil || count != 3 {
		t.Fatal(count, err)
	}
	args := []string{"policy", "review", "--history", dir, "--require-complete"}
	out, _ := runCLI(t, 3, append(args, "--json")...)
	report := validateReview(t, []byte(out))
	cov := report.Coverage
	if cov.Complete || cov.RouteAllowanceRequests != 2 || strings.Join(cov.Reasons, ",") != "temporary_route_allowance" || report.Observed.Records != 1500 || report.Observed.Bytes != 3072 || report.Baseline.Records != 1500 || report.Baseline.Bytes != 3072 {
		t.Fatal(report)
	}
	for _, format := range [][]string{nil, {"--markdown"}} {
		out, _ := runCLI(t, 3, append(args, format...)...)
		if !strings.Contains(out, "Temporary route allowance requests · 2") || !strings.Contains(out, "temporary route allowance") {
			t.Fatal(out)
		}
	}
}

func TestRegressionGateOffsetsAndInspectionVersions(t *testing.T) {
	packDir := func(first, second int) string {
		doc := embeddedPolicy(t)
		b := doc["d10_exfil_budget"].(map[string]any)
		b["block_scope"] = "route"
		var overrides []rules.RouteOverride
		for i, limit := range []int{first, second} {
			overrides = append(overrides, rules.RouteOverride{PathPrefix: []string{"/first", "/second"}[i], Limits: rules.Limits{
				ChallengeRecords: 1, BlockRecords: limit, ChallengePages: 2, BlockPages: 4,
			}})
		}
		b["route_overrides"] = overrides
		dir := t.TempDir()
		if err := writeJSON(filepath.Join(dir, "behaviors.json"), doc); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	base, candidate := packDir(4, 2), packDir(2, 4)
	pack, err := rules.Load(base)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "history")
	w, err := history.Open(history.Options{Dir: dir, Rules: pack, Mode: enforce.ModeShadow, PlanTTL: time.Minute, Templates: []string{"/first", "/second"}})
	if err != nil {
		t.Fatal(err)
	}
	client := enforce.Target{Tenant: "test", Scope: enforce.Session, Ref: "reader"}
	for _, route := range []string{"/first", "/second"} {
		for i := range 400 {
			size := 3
			if i == 0 && route == "/first" {
				size = 5
			}
			id := fmt.Sprintf("%s-%d", route, i)
			w.Admit(id, client, route, budget.Facts{Method: "GET", API: true, PageSize: size}, false, false, pack, enforce.DecisionRecord{Mode: enforce.ModeShadow, Action: enforce.ActionAllow})
			w.Observe(id, history.Response{Status: 200, Bytes: 1})
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	args := []string{"policy", "review", "--history", dir, "--candidate-dir", candidate, "--require-complete"}
	out, _ := runCLI(t, 0, append(args, "--json", "--fail-on-new-denial", "--fail-on-new-route-denial")...)
	gated, _ := runCLI(t, 3, append(args, "--json", "--fail-on-denial-regression")...)
	r := validateReview(t, []byte(gated))
	if out != gated || !r.Coverage.Complete || r.DenialRegression.NetDenials != -1 || r.DenialRegression.IncreasedDenials != 399 ||
		r.DenialRegression.RegressedRoutes != 1 || r.DenialRegression.RegressedPairs != 1 || len(r.Routes) != 2 {
		t.Fatal(r)
	}
	for _, route := range r.Routes {
		if route.RouteTemplate == "/first" {
			if route.Baseline.Denials() != 1 || route.Candidate.Denials() != 400 || route.DenialRegression.IncreasedDenials != 399 {
				t.Fatal(route)
			}
		} else if route.DenialRegression.NetDenials != -400 || route.DenialRegression.RegressedPairs != 0 {
			t.Fatal(route)
		}
	}
	text, _ := runCLI(t, 3, append(args, "--fail-on-denial-regression")...)
	if !strings.Contains(text, "--fail-on-denial-regression · Failed") || !strings.Contains(text, "Dry run only.") {
		t.Fatal(text)
	}

	same := []string{"policy", "review", "--history", dir, "--candidate-dir", base, "--require-complete", "--fail-on-denial-regression"}
	out, _ = runCLI(t, 0, append(same, "--json")...)
	fresh := validateReview(t, []byte(out))
	if *fresh.DenialRegression != (review.ReportRegression{}) || *fresh.Routes[0].DenialRegression != (review.DenialRegression{}) {
		t.Fatal(fresh)
	}
	files, err := filepath.Glob(filepath.Join(dir, "tg-budget-*.ndjson"))
	if err != nil || len(files) != 1 {
		t.Fatal(err, len(files))
	}
	data, err := os.ReadFile(files[0])
	const current = `"inspection_version":"3",`
	if err != nil || !strings.Contains(string(data), current) {
		t.Fatal("missing v3 header", err)
	}
	for _, header := range []string{"", `"inspection_version":"1",`, `"inspection_version":"2",`} {
		legacy := strings.Replace(string(data), current, header, 1)
		if err := os.WriteFile(files[0], []byte(legacy), 0600); err != nil {
			t.Fatal(err)
		}
		out, _ = runCLI(t, 3, append(same, "--json")...)
		old := validateReview(t, []byte(out))
		if old.Baseline != fresh.Baseline || old.Observed != fresh.Observed || old.Coverage.Complete || strings.Join(old.Coverage.Reasons, ",") != "inspection_semantics_changed" {
			t.Fatal(header, old)
		}
	}
	for _, format := range [][]string{nil, {"--markdown"}} {
		out, _ = runCLI(t, 3, append(same, format...)...)
		if !strings.Contains(out, "Capture fresh shadow traffic") {
			t.Fatal(out)
		}
	}
}

func TestIndependentRegressionRanking(t *testing.T) {
	r := review.Report{Candidate: &review.Impact{}, DenialRegression: &review.ReportRegression{RegressedRoutes: 13}}
	for i := range 13 {
		d := &review.DenialRegression{RegressedPairs: 1, IncreasedDenials: i + 1}
		if i == 10 {
			d.IncreasedIdentityBlocks = 2
		}
		if i > 10 {
			d.IncreasedCrossRouteDenials = 1
			d.IncreasedDenials = 0
		}
		route := review.RouteImpact{RouteTemplate: fmt.Sprintf("/route-%02d", i), Baseline: review.Impact{RouteLimited: 100 - i}, Candidate: &review.Impact{}, DenialRegression: d}
		if i > 10 {
			route.RouteTemplate = history.Unmapped
			route.MappingSource = history.Unmapped
			route.RouteID = fmt.Sprintf("id%d", 24-i)
		}
		r.Routes = append(r.Routes, route)
	}
	var w strings.Builder
	if err := writeColumns(&w, reviewText(r)); err != nil {
		t.Fatal(err)
	}
	for line := range strings.Lines(w.String()) {
		if len([]rune(strings.TrimSuffix(line, "\n"))) > 80 {
			t.Fatal(line)
		}
	}
	for _, out := range []string{w.String(), reviewMarkdown(r, nil)} {
		_, section, ok := strings.Cut(out, "Denial regression")
		if !ok || strings.Contains(section, "/route-02") || !strings.Contains(section, "Showing 10 regressed routes") {
			t.Fatal(out)
		}
		for _, label := range []string{"unmapped id12", "unmapped id13", "/route-10", "/route-09", "/route-03"} {
			_, section, ok = strings.Cut(section, label)
			if !ok {
				t.Fatalf("missing %s in order: %s", label, out)
			}
		}
	}
	if r.Routes[0].RouteTemplate != "/route-00" {
		t.Fatal("affected route order changed")
	}
}

func TestDenialRegressionGateScope(t *testing.T) {
	pack, err := rules.Load("")
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "history")
	w, err := history.Open(history.Options{Dir: dir, Rules: pack, Mode: enforce.ModeShadow, PlanTTL: time.Minute, Templates: []string{"/export"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"first", "second"} {
		w.Admit(id, enforce.Target{Tenant: "test", Scope: enforce.Session, Ref: "reader"}, "/export",
			budget.Facts{Method: "GET", API: true, Eligible: true}, false, false, pack, enforce.DecisionRecord{Mode: enforce.ModeShadow, Action: enforce.ActionAllow})
		w.Observe(id, history.Response{Status: 200, Records: 2})
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	policy := func(scope string, block int) string {
		doc := embeddedPolicy(t)
		d := doc["d10_exfil_budget"].(map[string]any)
		d["block_scope"], d["challenge_records"], d["block_records"] = scope, 1, block
		dir := t.TempDir()
		if err := writeJSON(filepath.Join(dir, "behaviors.json"), doc); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	limited, blocked := policy("route", 2), policy("identity", 2)
	check := func(base, candidate string, exit int) review.Report {
		t.Helper()
		out, _ := runCLI(t, exit, "policy", "review", "--history", dir, "--base-dir", base, "--candidate-dir", candidate, "--fail-on-denial-regression", "--require-complete", "--json")
		return validateReview(t, []byte(out))
	}
	r := check(limited, blocked, 3)
	if r.Baseline.RouteLimited != 1 || r.Candidate.IdentityBlocked != 1 || r.DenialRegression.NetDenials != 0 || r.DenialRegression.IncreasedIdentityBlocks != 1 || r.DenialRegression.RegressedPairs != 1 {
		t.Fatal(r)
	}
	r = check(blocked, limited, 0)
	if r.Baseline.IdentityBlocked != 1 || r.Candidate.RouteLimited != 1 || *r.DenialRegression != (review.ReportRegression{}) {
		t.Fatal(r)
	}
	r = check(t.TempDir(), policy("route", 4), 0)
	if r.Candidate.Challenged != 1 || *r.DenialRegression != (review.ReportRegression{}) {
		t.Fatal(r)
	}
}
