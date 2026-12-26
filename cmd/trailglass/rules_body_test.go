package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	embedded "github.com/0xauditx/trailglass/rules"
)

func TestRulesTestBody(t *testing.T) {
	dir := t.TempDir()
	data, err := embedded.Builtin.ReadFile("behaviors.json")
	if err != nil {
		t.Fatal(err)
	}
	for from, to := range map[string]string{
		`"blocked_tools": []`:                  `"blocked_tools": ["private_export"]`,
		`"challenge_resource_reads": 20`:       `"challenge_resource_reads": 1`,
		`"block_resource_reads": 40`:           `"block_resource_reads": 2`,
		`"graphql_block_introspection": false`: `"graphql_block_introspection": true`,
		`"graphql_max_aliases": 15`:            `"graphql_max_aliases": 1`,
	} {
		data = bytes.Replace(data, []byte(from), []byte(to), 1)
	}
	if err := os.WriteFile(filepath.Join(dir, "behaviors.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	const read = `{"jsonrpc":"2.0","method":"resources/read"}`
	const call = `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"private_export","arguments":{"data":"fixture-private"}}}`
	for _, tc := range []struct {
		path, body, section string
		want                map[string]any
	}{
		{"/mcp", "[" + call + "," + call + "," + read + `,{"jsonrpc":"2.0","method":"resources/list"}]`, "d11_mcp", map[string]any{
			"batch_size": 4.0, "tool_calls": 2.0, "resource_reads": 1.0, "enum_calls": 1.0, "sensitive_tool_calls": 2.0, "blocked_tool": true, "action": "block",
		}},
		{"/mcp", read, "d11_mcp", map[string]any{"action": "challenge", "resource_reads": 1.0}},
		{"/mcp", "[" + read + "," + read + "]", "d11_mcp", map[string]any{"action": "block", "resource_reads": 2.0}},
		{"/graphql", `{"query":"{ a: users { id } __schema { types { name } } }"}`, "d10_graphql", map[string]any{"aliases": 1.0, "introspection": true, "action": "block"}},
		{"/graphql", `{"query":"{ a: users { id } b: users { id } }"}`, "d10_graphql", map[string]any{"aliases": 2.0, "introspection": false, "action": "challenge"}},
	} {
		file := filepath.Join(dir, "body.txt")
		if err := os.WriteFile(file, []byte(tc.body), 0600); err != nil {
			t.Fatal(err)
		}
		options := [][]string{
			{"--method", "POST", "--path", tc.path, "--header", "Content-Type: application/json", "--body", tc.body},
			{"--method", "POST", "--path", tc.path, "--header", "Content-Type: application/json", "--body-file", file},
		}
		if tc.path == "/graphql" {
			var envelope struct{ Query string }
			if err := json.Unmarshal([]byte(tc.body), &envelope); err != nil {
				t.Fatal(err)
			}
			for _, q := range []string{envelope.Query, url.QueryEscape(envelope.Query)} {
				options = append(options, []string{"--method", "GET", "--path", tc.path + "?query=" + q})
			}
		}
		for _, option := range options {
			args := append([]string{"test", "--rules-dir", dir}, option...)
			for _, asJSON := range []bool{false, true} {
				var out bytes.Buffer
				if asJSON {
					args = append(args, "--json")
				}
				if err := rulesCommand(args, &out); err != nil {
					t.Fatal(err)
				}
				if strings.Contains(out.String(), "private") {
					t.Fatal("body leaked")
				}
				if !asJSON {
					if strings.Contains(out.String(), "D11 MCP") != (option[1] == "POST") || !strings.Contains(out.String(), "D10 GraphQL") || !strings.Contains(out.String(), "action="+tc.want["action"].(string)) {
						t.Fatal(out.String())
					}
					continue
				}
				var report map[string]any
				if err := json.Unmarshal(out.Bytes(), &report); err != nil {
					t.Fatal(err)
				}
				result, ok := report[tc.section].(map[string]any)
				if !ok {
					t.Fatal("missing", tc.section)
				}
				for key, want := range tc.want {
					if result[key] != want {
						t.Errorf("%s: got %v want %v", key, result[key], want)
					}
				}
			}
		}
	}
}

func TestRulesBodyBounds(t *testing.T) {
	file := filepath.Join(t.TempDir(), "body")
	args := []string{"test", "--method", "POST", "--path", "/mcp", "--header", "Content-Type: application/json"}
	run := func(extra ...string) error { return rulesCommand(append(args, extra...), new(bytes.Buffer)) }
	if err := os.WriteFile(file, make([]byte, 64<<10), 0600); err != nil {
		t.Fatal(err)
	}
	if err := run("--body-file", file); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, make([]byte, (64<<10)+1), 0600); err != nil {
		t.Fatal(err)
	}
	for _, extra := range [][]string{
		{"--body-file", "-"}, {"--body-file", file}, {"--body-file", filepath.Dir(file)},
		{"--body", strings.Repeat("x", (64<<10)+1)}, {"--body=", "--body-file", file},
		{"--body-file=", "--body", "{}"}, {"--method", "GET", "--body", "{}"},
	} {
		if err := run(extra...); !errors.Is(err, invalid) {
			t.Error("accepted invalid body options", extra[0])
		}
	}
}
