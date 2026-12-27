package main

import (
	"encoding/json"
	"go/ast"
	goparser "go/parser"
	"go/token"
	"maps"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/0xauditx/trailglass/internal/budget"
	"github.com/0xauditx/trailglass/internal/config"
	"github.com/0xauditx/trailglass/internal/console"
	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/history"
	"github.com/0xauditx/trailglass/internal/live"
	"github.com/0xauditx/trailglass/internal/review"
	"github.com/0xauditx/trailglass/internal/rules"
)

const schemaDir = "../../schemas"

type schemaDocument struct {
	Schema     string                     `json:"$schema"`
	Properties map[string]json.RawMessage `json:"properties"`
	Required   []string                   `json:"required"`
}

func readSchema(t *testing.T, name string) schemaDocument {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(schemaDir, name))
	if err != nil {
		t.Fatal(err)
	}
	var doc schemaDocument
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Schema != "https://json-schema.org/draft/2020-12/schema" || len(doc.Properties) == 0 {
		t.Fatalf("%s: expected draft 2020-12 and nonempty properties", name)
	}
	return doc
}

func TestJSONSchemas(t *testing.T) {
	files, err := filepath.Glob(filepath.Join(schemaDir, "*.schema.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("schema discovery: %v (%d files)", err, len(files))
	}
	for _, file := range files {
		t.Run(filepath.Base(file), func(t *testing.T) { readSchema(t, filepath.Base(file)) })
	}
}

func checkSchemaFields(t *testing.T, doc schemaDocument, fields []string) {
	t.Helper()
	got := slices.Sorted(maps.Keys(doc.Properties))
	slices.Sort(fields)
	if !slices.Equal(got, fields) {
		t.Errorf("schema fields %v, want %v", got, fields)
	}
}

func TestRuntimeConfigSchema(t *testing.T) {
	typ := reflect.TypeFor[config.RuntimeConfig]()
	var fields []string
	for i := range typ.NumField() {
		name, _, _ := strings.Cut(typ.Field(i).Tag.Get("json"), ",")
		if name != "-" && name != "" {
			fields = append(fields, name)
		}
	}
	checkSchemaFields(t, readSchema(t, "runtime_config.schema.json"), fields)
}

func TestDecisionAuditSchema(t *testing.T) {
	// The logger projects a private record distinct from the console decision.
	// Read its tags directly to catch new omitempty fields even when absent in samples.
	file, err := goparser.ParseFile(token.NewFileSet(), "../../internal/auditlog/logger.go", nil, goparser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	var fields, required []string
	for spec := range ast.Preorder(file) {
		decl, ok := spec.(*ast.TypeSpec)
		if !ok || decl.Name.Name != "record" {
			continue
		}
		for _, field := range decl.Type.(*ast.StructType).Fields.List {
			if field.Tag == nil {
				t.Fatal("audit field missing JSON tag")
			}
			tag, err := strconv.Unquote(field.Tag.Value)
			if err != nil {
				t.Fatal(err)
			}
			name, options, _ := strings.Cut(reflect.StructTag(tag).Get("json"), ",")
			if name == "-" {
				continue
			}
			fields = append(fields, name)
			if !strings.Contains(options, "omitempty") {
				required = append(required, name)
			}
		}
	}
	doc := readSchema(t, "decision_audit.schema.json")
	checkSchemaFields(t, doc, fields)
	if !slices.Contains(fields, "route_allowance_id") || slices.Contains(required, "route_allowance_id") {
		t.Fatal("expected optional route allowance ID")
	}
	slices.Sort(required)
	slices.Sort(doc.Required)
	if !slices.Equal(doc.Required, required) {
		t.Errorf("required audit fields %v, want %v", doc.Required, required)
	}
}

func TestBehaviorsSchema(t *testing.T) {
	data, err := os.ReadFile("../../rules/behaviors.json")
	if err != nil {
		t.Fatal(err)
	}
	var pack map[string]json.RawMessage
	if err := json.Unmarshal(data, &pack); err != nil {
		t.Fatal(err)
	}
	checkSchemaFields(t, readSchema(t, "behaviors.schema.json"), slices.Collect(maps.Keys(pack)))
}

func TestLiveOpenAPI(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(schemaDir, "openapi.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	spec := string(data)
	// Check path and operation indentation without requiring a YAML dependency.
	_, paths, ok := strings.Cut(spec, "\npaths:\n")
	paths, _, components := strings.Cut(paths, "\ncomponents:\n")
	if !strings.HasPrefix(spec, "openapi: 3.1.0\n") || !ok || !components || strings.Contains(spec, "\t") {
		t.Fatal("expected OpenAPI 3.1.0 with paths and components")
	}
	for path, methods := range map[string][]string{
		"/v1/authorize/{adapter}":        {"get", "post"},
		"/v1/observe":                    {"post"},
		"/__trailglass/pow/verify":       {"post"},
		"/metrics":                       {"get"},
		"/healthz":                       {"get"},
		"/readyz":                        {"get"},
		"/api/live/snapshot":             {"get"},
		"/api/live/profile":              {"get"},
		"/api/live/budgets":              {"get"},
		"/api/live/events":               {"get"},
		"/api/operator/route-allowances": {"post", "delete"},
		"/api/operator/mode":             {"post"},
		"/api/operator/blocks":           {"post", "delete"},
		"/api/operator/allowlist":        {"post"},
	} {
		_, body, found := strings.Cut("\n"+paths, "\n  "+path+":\n")
		body, _, _ = strings.Cut(body, "\n  /")
		for _, method := range methods {
			if !found || !strings.Contains("\n"+body, "\n    "+method+":\n") {
				t.Errorf("missing %s %s", method, path)
			}
		}
	}
	for _, key := range []string{
		"X-Trailglass-Auth", "X-Trailglass-Decision", "X-Trailglass-Request", "X-Trailglass-Session",
		"X-Trailglass-Credential", "X-Trailglass-Fingerprint", "X-Trailglass-Action", "X-Trailglass-Challenge",
		"enum: [all, limited, allowed]", "route_allowance_scope", "active_route_allowances", "route_allowance_id",
		"X-Trailglass-Operator", "Origin", "Sec-Fetch-Site", "'409':", "'503':",
	} {
		if !strings.Contains(spec, key) {
			t.Errorf("missing %s", key)
		}
	}
}

func TestBudgetOpenAPIFields(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(schemaDir, "openapi.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	_, schemas, ok := strings.Cut(string(data), "\n  schemas:\n")
	if !ok {
		t.Fatal("missing component schemas")
	}
	for _, typ := range []reflect.Type{reflect.TypeFor[live.BudgetSnapshot](), reflect.TypeFor[live.BudgetRow](), reflect.TypeFor[live.BudgetDecision](), reflect.TypeFor[live.RouteAllowance]()} {
		t.Run(typ.Name(), func(t *testing.T) {
			// The spec uses flow lists for required and eight spaces for property names.
			_, body, found := strings.Cut("\n"+schemas, "\n    "+typ.Name()+":\n")
			var component strings.Builder
			for line := range strings.Lines(body) {
				if !strings.HasPrefix(line, "      ") {
					break
				}
				component.WriteString(line)
			}
			header, properties, ok := strings.Cut(component.String(), "      properties:\n")
			if !found || !ok || !strings.Contains(header, "      additionalProperties: false\n") {
				t.Fatal("expected closed component")
			}
			_, list, ok := strings.Cut(header, "required: [")
			list, _, end := strings.Cut(list, "]")
			if !ok || !end {
				t.Fatal("missing required list")
			}
			var fields, required, wantFields, wantRequired []string
			for name := range strings.SplitSeq(list, ",") {
				required = append(required, strings.TrimSpace(name))
			}
			for line := range strings.Lines(properties) {
				name, _, ok := strings.Cut(strings.TrimPrefix(line, "        "), ":")
				if ok && !strings.HasPrefix(name, " ") {
					fields = append(fields, name)
				}
			}
			for i := range typ.NumField() {
				name, options, _ := strings.Cut(typ.Field(i).Tag.Get("json"), ",")
				if name == "-" {
					continue
				}
				wantFields = append(wantFields, name)
				if !strings.Contains(options, "omitempty") {
					wantRequired = append(wantRequired, name)
				}
			}
			for _, set := range [][]string{fields, required, wantFields, wantRequired} {
				slices.Sort(set)
			}
			if !slices.Equal(fields, wantFields) || !slices.Equal(required, wantRequired) {
				t.Fatalf("schema fields %v required %v, Go fields %v required %v", fields, required, wantFields, wantRequired)
			}
		})
	}
}

func TestBudgetConsoleContract(t *testing.T) {
	c, err := live.New(live.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	s, err := console.NewLive("127.0.0.1:0", c, console.LiveOptions{Tenant: "local", Demo: true})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	get := func(peer, filter string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "http://127.0.0.1:8787/api/live/budgets"+filter, nil)
		r.RemoteAddr = peer
		w := httptest.NewRecorder()
		s.HTTP.Handler.ServeHTTP(w, r)
		return w
	}
	if w := get("192.0.2.1:1234", ""); w.Code != 403 {
		t.Fatal(w.Code)
	}
	if w := get("127.0.0.1:1234", "?filter=unknown"); w.Code != 400 {
		t.Fatal(w.Code)
	}
	for n := range 2 {
		if n == 1 {
			c.Decide(t.Context(), live.RequestFacts{Tenant: "local", SessionRef: "reader", RouteTemplate: "/api/items"})
		}
		w := get("127.0.0.1:1234", "?filter=all")
		var got live.BudgetSnapshot
		d := json.NewDecoder(w.Body)
		d.DisallowUnknownFields()
		if err := d.Decode(&got); err != nil || w.Code != 200 || w.Header().Get("Content-Type") != "application/json" || got.Rows == nil || len(got.Rows) != n || got.RulesHash != c.Rules().Hash() || got.ObservedAt.IsZero() || got.WindowMS <= 0 {
			t.Fatal(w.Code, got, err)
		}
		if got.TotalRows != n || got.LimitedRows != 0 || n == 1 && (got.Rows[0].LastDecision == nil || got.Rows[0].CanAllow || got.Rows[0].LimitState != "") {
			t.Fatal("missing decision")
		}
	}
}

// Check the complete vocabulary used by policy_review.schema.json against
// actual CLI output, including nested objects, local refs and optional fields.
func validateReview(t *testing.T, raw []byte) review.Report {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(schemaDir, "policy_review.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	var value any
	var report review.Report
	if json.Unmarshal(b, &doc) != nil || json.Unmarshal(raw, &value) != nil || json.Unmarshal(raw, &report) != nil {
		t.Fatal("malformed review")
	}
	var check func(map[string]any, any)
	check = func(s map[string]any, v any) {
		t.Helper()
		if ref, ok := s["$ref"].(string); ok {
			s = doc["$defs"].(map[string]any)[strings.TrimPrefix(ref, "#/$defs/")].(map[string]any)
		}
		if c, ok := s["const"]; ok {
			if v != c {
				t.Fatal("version mismatch")
			}
			return
		}
		switch s["type"] {
		case "object":
			m, ok := v.(map[string]any)
			if !ok || s["additionalProperties"] != false {
				t.Fatal("expected closed object")
			}
			fields := s["properties"].(map[string]any)
			for _, name := range s["required"].([]any) {
				if _, ok := m[name.(string)]; !ok {
					t.Fatal("missing field", name)
				}
			}
			for k, child := range m {
				schema, ok := fields[k].(map[string]any)
				if !ok {
					t.Fatal("unexpected field", k)
				}
				check(schema, child)
			}
		case "array":
			a, ok := v.([]any)
			if !ok {
				t.Fatal("expected array")
			}
			for i, child := range a {
				check(s["items"].(map[string]any), child)
				if s["uniqueItems"] == true && slices.Contains(a[:i], child) {
					t.Fatal("duplicate reason")
				}
			}
		case "string":
			text, ok := v.(string)
			if !ok || text == "" {
				t.Fatal("expected nonempty string")
			}
		case "boolean":
			if _, ok := v.(bool); !ok {
				t.Fatal("expected boolean")
			}
		case "integer":
			n, ok := v.(float64)
			minimum, bounded := s["minimum"].(float64)
			if !ok || bounded && n < minimum || n != float64(int64(n)) {
				t.Fatal("integer outside schema constraints")
			}
		default:
			t.Fatal("unsupported review schema")
		}
	}
	check(doc, value)
	if (report.DenialRegression != nil) != (report.Candidate != nil) {
		t.Fatal("unexpected report regression presence")
	}
	for _, route := range report.Routes {
		if (route.DenialRegression != nil) != (report.Candidate != nil) {
			t.Fatal("unexpected route regression presence")
		}
	}
	// Keep older 1.0 reports valid, but always emit route fields on new runs.
	for _, key := range []string{"routes", "newly_denied_route_identities"} {
		if _, ok := value.(map[string]any)[key]; !ok {
			t.Fatal("missing route field", key)
		}
	}
	return report
}

func TestPolicyReviewSchemaAndGates(t *testing.T) {
	cfg, err := config.LoadRuntime(strings.NewReader(`{"budget_history_dir":"capture","budget_history_max_bytes":67108864}`))
	if err != nil || cfg.BudgetHistoryMaxBytes != history.SegmentBytes {
		t.Fatal("history config")
	}
	for _, raw := range []string{`{"budget_history_max_bytes":0}`, `{"budget_history_dir":"-"}`, `{"budget_history_max_bytes":1099511627777}`} {
		if _, err := config.LoadRuntime(strings.NewReader(raw)); err == nil {
			t.Fatal("invalid history config")
		}
	}
	flags, _, err := runtimeFlags("shield", []string{"--budget-history-dir", "capture", "--budget-history-max-bytes", "67108864"})
	if err != nil || flags.BudgetHistoryDir != cfg.BudgetHistoryDir || flags.BudgetHistoryMaxBytes != cfg.BudgetHistoryMaxBytes {
		t.Fatal("history flags")
	}
	pack, err := rules.Load("")
	if err != nil {
		t.Fatal(err)
	}
	candidate := t.TempDir()
	b, err := os.ReadFile("../../rules/behaviors.json")
	if err != nil {
		t.Fatal(err)
	}
	data := strings.Replace(string(b), `"route_overrides": []`, `"route_overrides": [{"path_prefix":"/api/new","challenge_records":1,"block_records":2,"challenge_pages":3,"block_pages":4}]`, 1)
	if err = os.WriteFile(filepath.Join(candidate, "behaviors.json"), []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "history")
	w, err := history.Open(history.Options{Dir: dir, Rules: pack, Mode: enforce.ModeShadow, PlanTTL: time.Minute, Templates: []string{"/api/new"}})
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	client := enforce.Target{Tenant: "tenant", Scope: enforce.Session, Ref: "test"}
	d := enforce.DecisionRecord{Mode: enforce.ModeShadow, Action: enforce.ActionAllow}
	facts := budget.Facts{Method: "GET", Eligible: true, API: true}
	for i, records := range []int{1, 10, 10} {
		id := strconv.Itoa(i)
		w.Admit(id, client, "/api/new", facts, false, false, pack, d)
		w.Observe(id, history.Response{Status: 200, Records: records, Bytes: 100})
	}
	facts.PageSize = 3
	w.Admit("large", client, "/api/new", facts, false, true, pack, d)
	w.Reserve("large", true, d)
	w.Settle("large", 2, true)
	w.Observe("large", history.Response{Status: 200, Records: 2, Bytes: 10})
	// Force an identity block for a different client under the candidate.
	client.Ref = "two"
	w.Admit("block", client, "/api/new", facts, false, true, pack, d)
	w.Reserve("block", true, d)
	w.Settle("block", 1, true)
	w.Observe("block", history.Response{Status: 200, Records: 1, Bytes: 9})
	client.Ref = "three"
	w.Admit("missing", client, "/not-mapped", facts, false, false, pack, d)
	w.Drop()
	c, err := live.New(live.Options{History: w})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	server, err := console.MetricsServer("127.0.0.1:0", c, nil)
	if err != nil {
		t.Fatal(err)
	}
	addHistoryMetrics(server, w)
	rec := httptest.NewRecorder()
	server.Handler.ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	if !strings.Contains(rec.Body.String(), "trailglass_live_budget_history_drops_total 1\n") || c.Snapshot().Counters["budget_history_drops"] != 1 {
		t.Fatal("drop counter missing")
	}
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
	args := []string{"policy", "review", "--history", dir}
	out, _ := runCLI(t, 0, append(args, "--json")...)
	if r := validateReview(t, []byte(out)); r.Candidate != nil || r.Baseline.Allowed != 6 || len(r.Routes) != 2 || r.Routes[0].Candidate != nil {
		t.Fatal(r)
	}
	runCLI(t, 2, append(args, "--fail-on-new-route-denial")...)
	runCLI(t, 2, append(args, "--fail-on-denial-regression")...)
	args = append(args, "--candidate-dir", candidate, "--base-dir", t.TempDir(), "--routes", filepath.Join(dir, "routes.json"))
	for _, gate := range []string{"--fail-on-block", "--fail-on-challenge", "--fail-on-new-denial", "--fail-on-new-route-denial", "--fail-on-denial-regression", "--require-complete"} {
		out, _ := runCLI(t, 3, append(args, "--json", gate)...)
		r := validateReview(t, []byte(out))
		if r.Candidate == nil || r.Candidate.Challenged != 3 || r.Candidate.IdentityBlocked != 1 || r.NewlyDeniedIdentities != 1 || r.Coverage.Complete ||
			r.NewlyDeniedRouteIdentities != 1 || len(r.Routes) != 2 || r.Routes[0].RouteTemplate != "/api/new" || r.Routes[0].Candidate.IdentityBlocked != 1 ||
			r.Coverage.Dropped != 1 || r.Coverage.Missing != 1 || r.Coverage.Unmapped != 1 || !slices.Contains(r.Coverage.Reasons, "unresolved_route_override") {
			t.Fatal(gate, r)
		}
	}
	file := filepath.Join(t.TempDir(), "report")
	runCLI(t, 3, append(args, "--require-complete", "--output", file)...)
	text, err := os.ReadFile(file)
	if err != nil || !strings.Contains(string(text), "Dry run only") || !strings.Contains(string(text), "Affected routes") ||
		!strings.Contains(string(text), "--route-templates") || !strings.Contains(string(text), "--routes") {
		t.Fatal("missing text report")
	}
	for line := range strings.Lines(string(text)) {
		if len([]rune(strings.TrimSuffix(line, "\n"))) > 80 {
			t.Fatal("long review line")
		}
	}
	runCLI(t, 1, append(args, "--output", file)...)
	runCLI(t, 2, "policy", "review")
	runCLI(t, 2, append(args, "--unknown")...)
	if err = os.WriteFile(filepath.Join(dir, "routes.json"), []byte(`{"schema_version":"9.0","routes":{}}`), 0600); err != nil {
		t.Fatal(err)
	}
	runCLI(t, 2, args...)
}
