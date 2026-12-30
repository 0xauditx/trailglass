package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/0xauditx/trailglass/internal/inspect"
	"github.com/0xauditx/trailglass/internal/rules"
)

func responseFixture(t *testing.T, wire []byte) string {
	t.Helper()
	file := filepath.Join(t.TempDir(), "private-response")
	if err := os.WriteFile(file, wire, 0600); err != nil {
		t.Fatal(err)
	}
	return file
}

func offlineReport(t *testing.T, args ...string) map[string]any {
	t.Helper()
	var buf bytes.Buffer
	if err := rulesCommand(append([]string{"test", "--json"}, args...), &buf); err != nil {
		t.Fatal(err)
	}
	var report map[string]any
	if err := json.Unmarshal(buf.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	return report
}

func TestOfflineShieldResponseParity(t *testing.T) {
	pack, err := rules.Load("")
	if err != nil {
		t.Fatal(err)
	}
	b := pack.Behaviors().ExfilBudget
	const jsonType = "application/json"
	const rows = `[{"email":1},{"id":2}]`
	const collection = `{"items":` + rows + `}`
	const structured = `"structuredContent":` + collection
	const text = `"content":[{"type":"text","text":"[{\"email\":1},{\"id\":2}]"}]`
	rpc := func(fields string) string { return `{"jsonrpc":"2.0","id":1,"result":{` + fields + `}}` }
	large := func(n int) string { return `[{"email":1},{"id":"` + strings.Repeat("x", n) + `"}]` }
	for _, tc := range []struct {
		name, media, encoding, body string
		records                     int
		truncated                   bool
		skip                        string
	}{
		{"collection", jsonType, "identity", collection, 2, false, ""},
		{"Elasticsearch", jsonType, "identity", `{"hits":{"hits":` + rows + `}}`, 2, false, ""},
		{"OData", jsonType, "identity", `{"value":` + rows + `}`, 2, false, ""},
		{"GraphQL edges", jsonType, "identity", `{"data":{"users":{"edges":[{"node":{"email":1}},{"node":{}}]}}}`, 2, false, ""},
		{"GraphQL nodes", jsonType, "identity", `{"data":{"users":{"nodes":` + rows + `}}}`, 2, false, ""},
		{"CSV", "text/csv", "identity", "email,id\na,1\nb,2\n", 2, false, ""},
		{"CSV no header", "text/csv; header=absent", "identity", "a,1\nb,2\n", 2, false, ""},
		{"NDJSON", "application/x-ndjson", "identity", "{\"email\":1}\n{}\n", 2, false, ""},
		{"gzip", jsonType, "gzip", collection, 2, false, ""},
		{"raw prefix", jsonType, "identity", large(70 << 10), 1, true, ""},
		{"expanded prefix", jsonType, "gzip", large(260 << 10), 1, true, ""},
		{"br", jsonType, "br", rows, 0, false, "unsupported_encoding"},
		{"zstd", jsonType, "zstd", rows, 0, false, "unsupported_encoding"},
		{"HEAD", jsonType, "identity", rows, 0, false, "head"},
		{"MCP structured", jsonType, "identity", rpc(structured), 2, false, ""},
		{"MCP text", jsonType, "identity", rpc(text), 2, false, ""},
		{"MCP dual", jsonType, "identity", rpc(text + "," + structured), 2, false, ""},
		{"MCP resource JSON", jsonType, "identity", rpc(`"contents":[{"mimeType":"application/json","text":"[{\"email\":1},{}]"}]`), 2, false, ""},
		{"MCP resource CSV", jsonType, "identity", rpc(`"contents":[{"mimeType":"text/csv","text":"email\na\nb\n"}]`), 2, false, ""},
		{"MCP SSE", "text/event-stream", "identity", "event: message\r\ndata: " + rpc(structured+","+text) + "\r\n\r\ndata: " + rpc(text) + "\n\n", 4, false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wire := []byte(tc.body)
			if tc.encoding == "gzip" {
				var compressed bytes.Buffer
				w := gzip.NewWriter(&compressed)
				_, err := w.Write(wire)
				if err := errors.Join(err, w.Close()); err != nil {
					t.Fatal(err)
				}
				wire = compressed.Bytes()
			}
			method := "POST"
			if tc.name == "HEAD" {
				method = "HEAD"
			}
			resp := &http.Response{StatusCode: 200, Request: httptest.NewRequest(method, "/mcp", nil),
				Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(wire))}
			resp.Header.Set("Content-Type", tc.media)
			resp.Header.Set("Content-Encoding", tc.encoding)
			var live inspect.Summary
			inspect.WrapBody(resp, inspect.Options{
				CollectionKeys: b.CollectionKeys, DefaultCollectionMode: b.DefaultCollectionMode, SensitiveKeys: b.SensitiveKeys,
			}, func(s inspect.Summary) { live = s })
			_, err := io.Copy(io.Discard, resp.Body)
			if err := errors.Join(err, resp.Body.Close()); err != nil {
				t.Fatal(err)
			}
			if live.RecordCount != tc.records || live.Truncated != tc.truncated || live.SkippedReason != tc.skip ||
				method != "HEAD" && live.BytesObserved != int64(len(wire)) {
				t.Fatalf("unexpected production summary: %+v", live)
			}
			report := offlineReport(t, "--path", "/mcp", "--method", method, "--response-body", responseFixture(t, wire),
				"--response-content-type", tc.media, "--response-content-encoding", tc.encoding)
			want := map[string]any{
				"bytes_observed": float64(live.BytesObserved), "record_count": float64(live.RecordCount),
				"sensitive_key_hits": float64(live.SensitiveKeyHits), "sensitive_field_density": live.SensitiveFieldDensity,
				"truncated": live.Truncated, "skipped_reason": live.SkippedReason,
			}
			if !reflect.DeepEqual(report["response"], want) {
				t.Fatalf("offline %+v, Shield %+v", report["response"], want)
			}
		})
	}
}

func TestResponseProjection(t *testing.T) {
	dir := t.TempDir()
	doc := embeddedPolicy(t)
	b := doc["d10_exfil_budget"].(map[string]any)
	b["block_scope"], b["api_warning"] = "route", "observe"
	b["route_overrides"] = []rules.RouteOverride{
		{PathPrefix: "/api/items", Limits: rules.Limits{ChallengeRecords: 5, BlockRecords: 10, ChallengePages: 1, BlockPages: 2, ChallengeBytes: 11, BlockBytes: 17}},
	}
	if err := writeJSON(filepath.Join(dir, "behaviors.json"), doc); err != nil {
		t.Fatal(err)
	}
	file := responseFixture(t, []byte("[1,2]"))
	for _, tc := range []struct {
		copies                   int
		route                    bool
		challenge, block, status any
		threshold, trigger, next string
	}{
		{1, false, nil, nil, nil, "none", "", "200 Allowed"},
		{125, false, 125.0, nil, 429.0, "challenge", "records", "429 PoW challenge"},
		{250, false, 125.0, 250.0, 403.0, "block", "records", "403 Identity blocked"},
		{2, true, nil, nil, nil, "none", "", "200 Allowed"},
		{3, true, 3.0, nil, nil, "challenge", "records+bytes", "200 Allowed (observe only)"},
		{4, true, 3.0, 4.0, 429.0, "block", "bytes", "429 Route limited"},
		{10000, true, 3.0, 4.0, 429.0, "block", "records+bytes", "429 Route limited"},
	} {
		args := []string{"--response-body", file, "--path", "/api/items/123"}
		if tc.copies != 1 {
			args = append(args, "--response-copies", strconv.Itoa(tc.copies))
		}
		prefix, scope, warning, status := "", "identity", "pow", 403.0
		if tc.route {
			args = append(args, "--rules-dir", dir)
			prefix, scope, warning, status = "/api/items", "route", "observe", 429
		}
		report := offlineReport(t, args...)
		want := map[string]any{
			"window": "1m0s", "copies": float64(tc.copies), "records": float64(tc.copies * 2), "bytes": float64(tc.copies * 5),
			"challenge_at_copy": tc.challenge, "block_at_copy": tc.block, "threshold": tc.threshold,
			"trigger": tc.trigger, "subsequent_status": tc.status, "pages_modeled": false,
		}
		if !reflect.DeepEqual(report["d10_projection"], want) || report["matched_prefix"] != prefix || report["block_scope"] != scope ||
			report["api_warning"] != warning || report["predicted_exhaustion_status"] != status {
			t.Fatalf("projection %v, want %v", report, want)
		}
		var buf strings.Builder
		if err := rulesCommand(append([]string{"test"}, args...), &buf); err != nil {
			t.Fatal(err)
		}
		checkColumns(t, buf.String())
		for _, part := range []string{"Response inspection", "D10 Export budget", "Projection · ", " · empty window", tc.next, "Delivered responses are not interrupted."} {
			if !strings.Contains(buf.String(), part) {
				t.Fatalf("missing %q: %s", part, buf.String())
			}
		}
	}
}

func TestResponseWireOnlyAtBounds(t *testing.T) {
	dir := t.TempDir()
	writeAPIPolicy(t, dir)
	file := responseFixture(t, nil)
	if err := os.Truncate(file, maxRuleResponse); err != nil {
		t.Fatal(err)
	}
	args := []string{"--rules-dir", dir, "--response-body", file, "--response-copies", "10000", "--response-content-encoding", "br"}
	p := offlineReport(t, args...)["d10_projection"].(map[string]any)
	if p["bytes"] != float64(maxRuleResponse)*10000 || p["records"] != 0.0 || p["trigger"] != "bytes" ||
		p["challenge_at_copy"] != 1.0 || p["block_at_copy"] != 1.0 || p["subsequent_status"] != 429.0 {
		t.Fatal(p)
	}
	var buf strings.Builder
	if err := rulesCommand(append([]string{"test"}, args...), &buf); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "unsupported_encoding") || !strings.Contains(buf.String(), "Record inspection skipped") {
		t.Fatal("missing skip reason or note")
	}
}

func TestResponsePrivacyAndComposition(t *testing.T) {
	dir := t.TempDir()
	doc := embeddedPolicy(t)
	b := doc["d10_exfil_budget"].(map[string]any)
	b["collection_keys"], b["sensitive_keys"] = []string{"private_rows"}, []string{"private_key"}
	if err := writeJSON(filepath.Join(dir, "behaviors.json"), doc); err != nil {
		t.Fatal(err)
	}
	file := responseFixture(t, []byte(`{"private_rows":[{"private_key":"private-value"},`))
	args := []string{"rules", "test", "--method", "POST", "--path", "/mcp", "--header", "Authorization: Bearer private-credential",
		"--header", "Content-Type: application/json", "--body", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		"--response-body", file, "--response-copies", "500", "--rules-dir", dir}
	for _, asJSON := range []bool{false, true} {
		if asJSON {
			args = append(args, "--json")
		}
		out, diag := runCLI(t, 0, args...)
		if diag != "" || strings.Contains(out, "private") || strings.Contains(out, dir) {
			t.Fatal("unexpected diagnostic or private output")
		}
		parts := []string{"D11 MCP", "Records (observed)", "403 Identity blocked", "copy 500"}
		if asJSON {
			parts = []string{`"d11_mcp":`, `"detected":true`, `"record_count":1`, `"sensitive_key_hits":1`, `"truncated":true`, `"subsequent_status":403`}
		} else {
			checkColumns(t, out)
		}
		for _, part := range parts {
			if !strings.Contains(out, part) {
				t.Errorf("missing %s", part)
			}
		}
	}
}

func TestResponseFileAndFlagErrors(t *testing.T) {
	file := responseFixture(t, []byte("[]"))
	dir := filepath.Dir(file)
	if err := os.Symlink(file, file+".link"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"", "-", "https://example.org/private", dir, file + ".link"} {
		if err := rulesCommand([]string{"test", "--response-body", name}, io.Discard); !errors.Is(err, invalid) || strings.Contains(err.Error(), "private") {
			t.Fatal("invalid response file classification")
		}
	}
	for _, option := range []string{"--response-content-type=private", "--response-content-encoding=", "--response-content-type=text/csv\r\nprivate"} {
		err := rulesCommand([]string{"test", "--response-body", file, option}, io.Discard)
		if !errors.Is(err, invalid) || strings.Contains(err.Error(), "private") {
			t.Fatal("invalid response metadata classification")
		}
	}
	if err := os.Truncate(file, maxRuleResponse+1); err != nil {
		t.Fatal(err)
	}
	out, diag := runCLI(t, 2, "rules", "test", "--response-body", file)
	if out != "" || !strings.Contains(diag, "16 MiB") || strings.Contains(diag, "private") {
		t.Fatal("oversize file diagnostic")
	}
	out, diag = runCLI(t, 1, "rules", "test", "--response-body", file+".missing")
	if out != "" || strings.Contains(diag, dir) || strings.Contains(diag, "private") || !strings.Contains(diag, "response file") {
		t.Fatal("file diagnostic")
	}
	for _, flag := range []string{"--response-content-type=application/json", "--response-content-encoding=identity", "--response-copies=1"} {
		name, _, _ := strings.Cut(flag, "=")
		err := rulesCommand([]string{"test", flag}, io.Discard)
		if !errors.Is(err, invalid) || err.Error() != name+" requires --response-body" {
			t.Fatal(err)
		}
	}
	for _, copies := range []string{"0", "-1", "10001"} {
		err := rulesCommand([]string{"test", "--response-body", file, "--response-copies", copies}, io.Discard)
		if !errors.Is(err, invalid) || err.Error() != "--response-copies must be between 1 and 10000" {
			t.Fatal(err)
		}
	}
}

func TestSafeFlagDiagnostics(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"shield", "--private-name=private-value"}, `unknown flag for "shield"; run 'trailglass shield --help' for available flags`},
		{[]string{"rules", "test", "private-value"}, `unexpected positional argument for "rules test"; run 'trailglass rules test --help'`},
		{[]string{"rules", "test", "--response-copies", "private-value"}, "invalid value for --response-copies; run 'trailglass rules test --help'"},
		{[]string{"rules", "test", "--response-body"}, "invalid value for --response-body; run 'trailglass rules test --help'"},
		{[]string{"rules", "test", "--json=private-value"}, "invalid value for --json; run 'trailglass rules test --help'"},
		{[]string{"rules", "test", "--header", `private-value" for flag -json`}, "invalid value for --header; run 'trailglass rules test --help'"},
		{[]string{"authorize", "--budget-history-dir=private-value"}, "--budget-history-dir is only available with shield; run 'trailglass authorize --help'"},
	} {
		out, diag := runCLI(t, 2, tc.args...)
		if out != "" || diag != "trailglass: "+tc.want+"\n" {
			t.Errorf("expected %q, unexpected output", tc.want)
		}
	}
	for _, name := range []string{"budget-history-dir", "budget-history-max-bytes", "console-listen", "operator-token-file", "upstream"} {
		_, _, err := runtimeFlags("authorize", []string{"--" + name, "private-value"})
		if !errors.Is(err, invalid) || !strings.Contains(err.Error(), "--"+name+" is only available with shield") || strings.Contains(err.Error(), "private") {
			t.Errorf("missing safe diagnostic for %s", name)
		}
	}
}

func TestResponseMediaInference(t *testing.T) {
	for _, tc := range []struct {
		ext, body, override, media string
	}{
		{".CsV", "id\n1\n2\n", "", "text/csv"},
		{".sse", "data: " + `{"jsonrpc":"2.0","id":1,"result":{"structuredContent":{"items":[{},{}]}}}` + "\n\n", "", "text/event-stream"},
		{".ndjson", "{}\n{}\n", "", "application/x-ndjson"},
		{".JSONL", "{}\n{}\n", "", "application/x-ndjson"},
		{".txt", "[{},{}]", "", "application/json"},
		{".csv", "[{},{}]", "application/json", "application/json"},
		{".json", "1\n2\n", "text/csv; header=absent; name=private", "text/csv"},
	} {
		file := filepath.Join(t.TempDir(), "private"+tc.ext)
		if err := os.WriteFile(file, []byte(tc.body), 0600); err != nil {
			t.Fatal(err)
		}
		args := []string{"--response-body", file}
		if tc.override != "" {
			args = append(args, "--response-content-type", tc.override)
		}
		if got := offlineReport(t, args...)["response"].(map[string]any)["record_count"]; got != 2.0 {
			t.Errorf("%s: got %v records", tc.ext, got)
		}
		var out strings.Builder
		if err := rulesCommand(append([]string{"test"}, args...), &out); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), "Media type") || !strings.Contains(out.String(), tc.media) ||
			strings.Contains(out.String(), "private") || strings.Contains(out.String(), "--response-content-type") {
			t.Errorf("%s: unexpected output %s", tc.ext, out.String())
		}
	}
	for _, body := range []string{"[", "[{},", "[]"} {
		var out strings.Builder
		if err := rulesCommand([]string{"test", "--response-body", responseFixture(t, []byte(body))}, &out); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(out.String(), "--response-content-type") != (body == "[") {
			t.Fatal(out.String())
		}
	}
}

func TestOfflineMCPAdvisory(t *testing.T) {
	dir := t.TempDir()
	writeAPIPolicy(t, dir)
	const list = `{"jsonrpc":"2.0","method":"tools/list"}`
	body := "[" + strings.Repeat(list+",", 5) + list + "]"
	got := offlineReport(t, "--rules-dir", dir, "--method", "POST", "--path", "/mcp",
		"--header", "Content-Type: application/json", "--body", body)["d11_mcp"].(map[string]any)
	if got["action"] != "allow" || got["reason"] != "mcp_tool_abuse" {
		t.Fatal(got)
	}
}
