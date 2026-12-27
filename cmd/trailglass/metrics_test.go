package main

import (
	"encoding/json"
	"image"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/0xauditx/trailglass/internal/console"
	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/gateway"
	"github.com/0xauditx/trailglass/internal/history"
	"github.com/0xauditx/trailglass/internal/live"
	"github.com/0xauditx/trailglass/internal/rules"
	"github.com/0xauditx/trailglass/internal/shield"
	"github.com/0xauditx/trailglass/internal/store"
)

type metricsStore struct{ *store.Memory }

func (metricsStore) Stats() store.RedisStats { return store.RedisStats{} }

func TestShieldDeploymentMetrics(t *testing.T) {
	pack, err := rules.Load("")
	if err != nil {
		t.Fatal(err)
	}
	h, err := history.Open(history.Options{Dir: filepath.Join(t.TempDir(), "history"), Rules: pack, Mode: enforce.ModeShadow, PlanTTL: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := h.Close(); err != nil {
			t.Error(err)
		}
	}()
	db := metricsStore{store.NewMemory(8)}
	defer db.Close()
	c, err := live.New(live.Options{Rules: pack, History: h, Budgets: db, StoreBackend: "redis"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	server, err := console.MetricsServer("127.0.0.1:0", c, nil)
	if err != nil {
		t.Fatal(err)
	}
	addHistoryMetrics(server, h)
	rec := httptest.NewRecorder()
	server.Handler.ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	if rec.Code != http.StatusOK {
		t.Fatal(rec.Code)
	}
	gate, err := gateway.New("", "envoy", []byte("fixture"), shield.Config{Tenant: "local"}, c)
	if err != nil {
		t.Fatal(err)
	}
	defer gate.Close()
	metrics, err := console.MetricsServer("127.0.0.1:0", c, nil)
	if err != nil {
		t.Fatal(err)
	}
	appendMetrics(metrics, gate.WriteMetrics)
	gw := httptest.NewRecorder()
	metrics.Handler.ServeHTTP(gw, httptest.NewRequest("GET", "/metrics", nil))
	if gw.Code != 200 || strings.Contains(rec.Body.String(), "trailglass_gateway_") || strings.Count(gw.Body.String(), "trailglass_gateway_observations_total{") != 10 {
		t.Fatal("incorrect metrics listener")
	}
	for _, result := range []string{"accepted", "duplicate", "unmatched", "expired", "invalid", "unauthorized", "conflict", "settling", "settlement_error", "disabled"} {
		if !strings.Contains(gw.Body.String(), `trailglass_gateway_observations_total{result="`+result+`"} 0`) {
			t.Error(result)
		}
	}
	// Require a sample, including labeled series and histogram buckets. A
	// TYPE declaration alone does not make a metric queryable.
	exported := map[string]bool{}
	sample := regexp.MustCompile(`(?m)^(trailglass_(?:live|gateway)_\w+)(?:\{[^}\n]*\})?[ \t]+\S+`)
	for _, match := range sample.FindAllStringSubmatch(rec.Body.String()+gw.Body.String(), -1) {
		exported[match[1]] = true
	}
	metric := regexp.MustCompile(`\btrailglass_(?:live|gateway)_\w+\b`)
	check := func(source, expr string) []string {
		t.Helper()
		names := metric.FindAllString(expr, -1)
		for _, name := range names {
			if !exported[name] {
				t.Errorf("%s references %s without a /metrics sample", source, name)
			}
		}
		return names
	}

	raw, err := os.ReadFile("../../deploy/grafana/trailglass-dashboard.json")
	if err != nil {
		t.Fatal(err)
	}
	var dashboard struct {
		Panels []struct {
			ID      int
			Title   string
			GridPos struct{ X, Y, W, H int }
			Targets []struct{ Expr string }
		}
	}
	if err := json.Unmarshal(raw, &dashboard); err != nil {
		t.Fatal(err)
	}
	positions := map[int]image.Rectangle{}
	plotted := map[string]bool{}
	for _, panel := range dashboard.Panels {
		p := panel.GridPos
		if _, exists := positions[panel.ID]; exists || p.X < 0 || p.Y < 0 || p.W <= 0 || p.H <= 0 || p.X+p.W > 24 {
			t.Errorf("invalid grid position or duplicate panel %d: %+v", panel.ID, p)
		}
		rect := image.Rect(p.X, p.Y, p.X+p.W, p.Y+p.H)
		for id, other := range positions {
			if rect.Overlaps(other) {
				t.Errorf("panels %d and %d overlap", id, panel.ID)
			}
		}
		positions[panel.ID] = rect
		for _, target := range panel.Targets {
			for _, name := range check(panel.Title, target.Expr) {
				plotted[name] = true
			}
		}
	}
	for _, name := range []string{"would_block", "would_challenge", "d10_api_warnings", "d10_budget_reached", "d10_route_denials", "d10_identity_blocks", "budget_history_drops", "route_allowance_hits"} {
		if !plotted["trailglass_live_"+name+"_total"] {
			t.Errorf("dashboard missing %s", name)
		}
	}

	for _, name := range []string{"observation_expected_total", "observations_total", "pending", "pending_expired_total", "pending_capacity_rejections_total", "terminal_evictions_total", "observation_enabled"} {
		if !plotted["trailglass_gateway_"+name] {
			t.Errorf("gateway panel missing %s", name)
		}
	}
	if !plotted["trailglass_live_active_route_allowances"] {
		t.Error("dashboard missing active route allowances")
	}
	alerts, err := os.ReadFile("../../deploy/prometheus/alerts.yml")
	if err != nil {
		t.Fatal(err)
	}
	// Scan the entire rule file so folded and literal multiline expressions
	// are covered without relying on a YAML dependency.
	rulesText := strings.Join(strings.Fields(string(alerts)), " ")
	check("alerts.yml", rulesText)
	for _, name := range []string{"PendingExpired", "Unmatched", "NoCallbacks"} {
		if !strings.Contains(rulesText, "alert: TrailglassGateway"+name+" ") {
			t.Error(name)
		}
	}
	if !strings.Contains(rulesText, `reason=~"unsupported_encoding|global_budget_exceeded|other"`) {
		t.Error("unexpected inspection failure reasons")
	}

	for _, rule := range []struct{ name, counter, threshold, severity string }{
		{"TrailglassD10IdentityBlock", "d10_identity_blocks", "> 0", "critical"},
		{"TrailglassD10RouteDenialBurst", "d10_route_denials", ">= 20", "warning"},
		{"TrailglassBudgetHistoryDrops", "budget_history_drops", "> 0", "warning"},
	} {
		want := "alert: " + rule.name + " expr: increase(trailglass_live_" + rule.counter +
			"_total[5m]) " + rule.threshold + " labels: severity: " + rule.severity
		if !strings.Contains(rulesText, want) {
			t.Errorf("missing or incorrect alert %s", rule.name)
		}
	}
	if strings.Contains(rulesText, "trailglass_live_d10_exfil_blocks_total") {
		t.Error("combined D10 counter cannot distinguish normal route limits from identity blocks")
	}
}
