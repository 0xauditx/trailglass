package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0xauditx/trailglass/internal/config"
	"github.com/0xauditx/trailglass/internal/review"
	"github.com/0xauditx/trailglass/internal/rules"
)

func TestInitBudgetHistoryValidation(t *testing.T) {
	root := t.TempDir()
	private := filepath.Join(root, "private")
	link := filepath.Join(root, "link")
	public := filepath.Join(root, "public")
	if err := os.Mkdir(private, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(private, link); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(public, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(public, 0755); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(root, "trial")
	initArgs := []string{"--out", out, "--upstream", "http://127.0.0.1:9000"}
	for _, flag := range []string{
		"--route-templates=items", "--route-templates=/api/orders,", "--route-templates=/api/../orders",
		"--route-templates=/api/{id", "--route-templates=/items?key=value", "--route-templates=/api/orders,/api/orders",
		"--budget-history-dir=-", "--budget-history-dir=" + link, "--budget-history-dir=" + public,
		"--budget-history-dir=" + filepath.Join(out, "rules"),
	} {
		if err := initCommand(append(initArgs, flag)); !errors.Is(err, invalid) {
			t.Fatal("invalid init option accepted", err)
		}
	}
	checkMode(t, public, os.ModeDir|0755)
	external := filepath.Join(root, "capture", "history")
	if err := initCommand(append(initArgs, "--budget-history-dir", external, "--route-templates", "/teams/{team}, /orders")); err != nil {
		t.Fatal(err)
	}
	checkMode(t, external, os.ModeDir|0700)
}

func TestDoctorBudgetHistory(t *testing.T) {
	pack, err := rules.Load("")
	if err != nil {
		t.Fatal(err)
	}
	r := config.DefaultRuntime()
	if got := checkBudgetHistory(r, pack); got.Status != pass {
		t.Fatal(got)
	}
	dir := t.TempDir()
	r.BudgetHistoryDir = filepath.Join(dir, "new")
	if got := checkBudgetHistory(r, pack); got.Status != warn || !strings.Contains(got.Message, "route_templates") ||
		!strings.Contains(got.Message, "unresolved_route_override") {
		t.Fatal(got)
	}
	rulesDir := t.TempDir()
	writeAPIPolicy(t, rulesDir)
	overrides, err := rules.Load(rulesDir)
	if err != nil {
		t.Fatal(err)
	}
	if got := checkBudgetHistory(r, overrides); got.Status != pass {
		t.Fatal(got)
	}
	r.RouteTemplates = []string{"/api/customers"}
	if got := checkBudgetHistory(r, pack); got.Status != pass {
		t.Fatal(got)
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 0 {
		t.Fatal("doctor left history files", err)
	}
	if err := os.Symlink(dir, r.BudgetHistoryDir); err != nil {
		t.Fatal(err)
	}
	if got := checkBudgetHistory(r, pack); got.Status != fail {
		t.Fatal(got)
	}
	if err := os.Chmod(dir, 0500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chmod(dir, 0700); err != nil {
			t.Error(err)
		}
	})
	for _, path := range []string{dir, filepath.Join(dir, "not-writable"), filepath.Join(dir, "missing", "history")} {
		r.BudgetHistoryDir = path
		if got := checkBudgetHistory(r, pack); got.Status != fail {
			t.Fatal(got)
		}
	}
	r.BudgetHistoryMaxBytes = config.HistorySegmentBytes - 1
	runtime := filepath.Join(t.TempDir(), "runtime.json")
	if err := writeJSON(runtime, r); err != nil {
		t.Fatal(err)
	}
	out, _ := runCLI(t, 3, "doctor", "--runtime-config", runtime)
	if !strings.Contains(out, "FAIL  budget_history") || !strings.Contains(out, "budget_history_max_bytes") {
		t.Fatal(out)
	}
}

func TestDoctorBudgetPosture(t *testing.T) {
	pack, err := rules.Load("")
	if err != nil {
		t.Fatal(err)
	}
	r := config.DefaultRuntime()
	if got := checkBudgetPosture(r, pack); got.Status != warn || !strings.Contains(got.Message, "fingerprint_net") ||
		!strings.Contains(got.Message, "shared NAT") {
		t.Fatal(got)
	}
	r.CredentialHeaders = []string{"Authorization"}
	if got := checkBudgetPosture(r, pack); got.Status != pass {
		t.Fatal(got)
	}
	r.Mode = "enforce"
	if got := checkBudgetPosture(r, pack); got.Status != warn || !strings.Contains(got.Message, "block_scope=identity api_warning=pow") ||
		!strings.Contains(got.Message, "credential-only") {
		t.Fatal(got)
	}
	r.SessionCookie = "sid"
	if got := checkBudgetPosture(r, pack); got.Status != pass || !strings.Contains(got.Message, "session → credential → fingerprint_net") {
		t.Fatal(got)
	}
}

func TestReviewAffectedRoutesLimit(t *testing.T) {
	r := review.Report{Candidate: &review.Impact{}, Coverage: review.Coverage{Complete: true}}
	for i := range 11 {
		r.Routes = append(r.Routes, review.RouteImpact{RouteTemplate: fmt.Sprintf("/api/route-%02d", i),
			Baseline: review.Impact{RouteLimited: 1}, Candidate: &review.Impact{Allowed: 1}, AdditionalRecords: 50})
	}
	r.Routes = append(r.Routes, review.RouteImpact{RouteTemplate: "/unchanged", Candidate: &review.Impact{}})
	var out strings.Builder
	if err := writeColumns(&out, reviewText(r)); err != nil {
		t.Fatal(err)
	}
	if strings.Count(out.String(), "/api/route-") != 10 || strings.Contains(out.String(), "/api/route-10") ||
		!strings.Contains(out.String(), "--json") || strings.Contains(out.String(), "/unchanged") {
		t.Fatal(out.String())
	}
	for _, text := range []string{out.String(), usage} {
		for line := range strings.Lines(text) {
			if len([]rune(strings.TrimSuffix(line, "\n"))) > 80 {
				t.Fatal(line)
			}
		}
	}
}
