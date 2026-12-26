package main

import (
	"encoding/json"
	"go/ast"
	goparser "go/parser"
	"go/token"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/0xauditx/trailglass/internal/config"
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
		"/v1/authorize/{adapter}":  {"get", "post"},
		"/v1/observe":              {"post"},
		"/__trailglass/pow/verify": {"post"},
		"/metrics":                 {"get"},
		"/healthz":                 {"get"},
		"/readyz":                  {"get"},
		"/api/live/snapshot":       {"get"},
		"/api/live/profile":        {"get"},
		"/api/live/events":         {"get"},
		"/api/operator/mode":       {"post"},
		"/api/operator/blocks":     {"post", "delete"},
		"/api/operator/allowlist":  {"post"},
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
		"X-Trailglass-Operator", "Origin", "Sec-Fetch-Site", "'409':", "'503':",
	} {
		if !strings.Contains(spec, key) {
			t.Errorf("missing %s", key)
		}
	}
}
