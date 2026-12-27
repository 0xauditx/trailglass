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
	args = append(args, "--candidate-dir", candidate, "--fail-on-new-route-denial", "--require-complete")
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
		"### Policy Changes", "- `block_scope` changed from `identity` to `route`",
		"- `route_override` changed from `false` to `true` on " + escaped,
		"### Exposure Trade-off", "Newly blocked route/identity pairs · 1", "Additional records permitted · 0",
		"### Coverage & Gate Verification", "**Complete coverage.**", "0 dropped events · 0 unmapped requests · 0 missing responses",
		"- `--fail-on-new-route-denial` · **Failed**", "- `--require-complete` · **Passed**",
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
