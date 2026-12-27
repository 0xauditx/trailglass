package rules

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/0xauditx/trailglass/internal/fingerprint"
	embedded "github.com/0xauditx/trailglass/rules"
)

func defaults(t *testing.T) fstest.MapFS {
	t.Helper()
	files := fstest.MapFS{}
	for _, name := range filenames {
		data, err := embedded.Builtin.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		files[name] = &fstest.MapFile{Data: data}
	}
	return files
}

func TestEmbedded(t *testing.T) {
	s, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.New()
	files := defaults(t)
	for _, name := range filenames {
		hash.Write(files[name].Data)
	}
	if s.Version() != "2.0" || s.Hash() != hex.EncodeToString(hash.Sum(nil)) {
		t.Fatal(s.Hash())
	}
	b := s.Behaviors()
	p, m, e := b.PathSweep, b.MultiToolchain, b.ExfilBudget
	if time.Duration(p.Window) != time.Minute || p.ChallengePaths != 25 || p.BlockPaths != 40 || p.ChallengeErrors != 10 || p.BlockErrors != 20 || !p.Discount429 || p.MaxTrackedPathsPerScope != 64 {
		t.Fatal(p)
	}
	if time.Duration(m.Window) != 5*time.Minute || m.MinDistinctFamilies != 4 || !m.RequireNonBrowserFamily || !m.ScannerPlusBrowserChallenge || m.Action != "challenge" {
		t.Fatal(m)
	}
	if time.Duration(e.Window) != time.Minute || e.ChallengeRecords != 250 || e.BlockRecords != 500 || e.ChallengePages != 15 || e.BlockPages != 30 || e.MaxInflightPerScope != 8 || e.GraphQLBlockIntrospection || e.GraphQLMaxAliases != 15 || len(e.SensitiveKeys) != 10 {
		t.Fatal(e)
	}
	if len(s.Decoys(false)) != 5 || len(s.Decoys(true)) != 7 {
		t.Fatal("opt-in routes")
	}
	for _, r := range s.Decoys(false) {
		if r.SimulatedWrite {
			t.Fatal(r)
		}
	}
	profiles := s.Profiles()
	got := fingerprint.MatchSignals("t13d1516h2_8daaf6152771_ab7e3b40a677", "Chrome/120", nil, profiles)
	if !got.StackMismatch || !slices.Contains(got.MatchedProfileIDs, "proxy_mitm_go") {
		t.Fatal(got)
	}
	for _, ua := range []string{"python-httpx/1", "curl/1", "ffuf/1", "Go-http-client/1.1", "ARTEX", "HeadlessChrome/1"} {
		if got := fingerprint.MatchSignals("", ua, nil, profiles); len(got.MatchedProfileIDs) != 1 {
			t.Fatal(ua, got)
		}
	}
	profiles[0].ID = ""
	e.SensitiveKeys[0] = ""
	s.Decoys(false)[0].Methods[0] = "POST"
	if s.Profiles()[0].ID == "" || s.Behaviors().ExfilBudget.SensitiveKeys[0] == "" || s.Decoys(false)[0].Methods[0] != "GET" {
		t.Fatal("mutable snapshot")
	}
}

func TestOverride(t *testing.T) {
	dir := t.TempDir()
	original, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	data := defaults(t)["behaviors.json"].Data
	data = bytes.Replace(data, []byte("250"), []byte("300"), 1)
	data = bytes.Replace(data, []byte("[]"), []byte(`[{"path_prefix":"/v1/","challenge_records":2,"block_records":4,"challenge_pages":1,"block_pages":2}]`), 1)
	file := filepath.Join(dir, "behaviors.json")
	if err := os.WriteFile(file, data, 0600); err != nil {
		t.Fatal(err)
	}
	s, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if original.Hash() == s.Hash() || s.Behaviors().ExfilBudget.ChallengeRecords != 300 || len(s.Profiles()) != len(original.Profiles()) {
		t.Fatal("override not applied")
	}
	s.Behaviors().ExfilBudget.RouteOverrides[0].PathPrefix = ""
	if err := os.WriteFile(file, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if bad, err := Load(dir); bad != nil || err == nil {
		t.Fatal("accepted broken update")
	}
	if s.Behaviors().ExfilBudget.RouteOverrides[0].PathPrefix != "/v1/" || original.Behaviors().ExfilBudget.ChallengeRecords != 250 {
		t.Fatal("previous snapshot changed")
	}
}

func TestRejectInvalid(t *testing.T) {
	const route = `{"path_prefix":"/users","challenge_records":1,"block_records":3,"challenge_pages":1,"block_pages":2}`
	for _, tc := range []struct{ file, from, to string }{
		{"behaviors", "60s", "0s"}, {"behaviors", "5m", "25h"}, {"behaviors", "250", "500"}, {"behaviors", "250", "-1"},
		{"behaviors", "250", "null"}, {"behaviors", "250", `250,"challenge_records":1`}, {"behaviors", "250", `250,"unknown":1`},
		{"behaviors", "challenge_paths", "Challenge_paths"}, {"behaviors", "64", "39"}, {"behaviors", "64", "999999999"},
		{"behaviors", `"discount_429": true`, `"discount_429": false`}, {"behaviors", `"challenge"`, `"block"`}, {"behaviors", `"phone"`, `"EMAIL"`},
		{"behaviors", "[]", "[" + route + "," + route + "]"}, {"behaviors", "[]", "[" + strings.Replace(route, "/users", "/../users", 1) + "]"},
		{"fingerprints", "proxy_mitm_go", "go_net_http_tls"}, {"fingerprints", "ab7e3b40a677", "invalid"},
		{"fingerprints", "prefix", "regex"}, {"fingerprints", `"match"`, `"regex"`}, {"fingerprints", "MCP-Client-Name", "Authorization"},
		{"decoys", "/swagger-internal.json", "/.env"}, {"decoys", "201", "200"}, {"decoys", "POST", "GET"}, {"decoys", "2.0", "2.1"},
	} {
		files := defaults(t)
		f := files[tc.file+".json"]
		if !bytes.Contains(f.Data, []byte(tc.from)) {
			t.Fatal(tc)
		}
		f.Data = bytes.Replace(f.Data, []byte(tc.from), []byte(tc.to), 1)
		if s, err := Compile(files); s != nil || err == nil {
			t.Errorf("accepted %+v", tc)
		}
	}
	for _, data := range [][]byte{nil, []byte("{"), []byte("{}{}"), {0xff}, bytes.Repeat([]byte(" "), maxFileBytes+1)} {
		files := defaults(t)
		files["decoys.json"].Data = data
		if _, err := Compile(files); err == nil {
			t.Fatal("invalid bytes accepted")
		}
	}
	files := defaults(t)
	files["decoys.json"].Mode = fs.ModeSymlink
	if _, err := Compile(files); err == nil {
		t.Fatal("symlink accepted")
	}
	delete(files, "decoys.json")
	if _, err := Compile(files); err == nil {
		t.Fatal("missing file accepted")
	}
}

func TestRejectDirectoryEntries(t *testing.T) {
	dir := t.TempDir()
	if err := os.Symlink(dir, filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{dir, filepath.Join(dir, "link")} {
		if _, err := Load(d); err == nil {
			t.Fatal("symlink accepted")
		}
	}
	for _, name := range []string{"unknown.json", "behaviors.json"} {
		d := t.TempDir()
		if err := os.WriteFile(filepath.Join(d, name), []byte(strings.Repeat(" ", maxFileBytes+1)), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(d); err == nil {
			t.Fatal(name)
		}
	}
}

func TestMCPGuardDefaults(t *testing.T) {
	files := defaults(t)
	pack, err := Compile(files)
	if err != nil {
		t.Fatal(err)
	}
	g := pack.Behaviors().MCPGuard
	if time.Duration(g.Window) != time.Minute || g.MaxBatchSize != 10 || g.ChallengeToolCalls != 30 ||
		g.ChallengeResourceReads != 20 || g.BlockResourceReads != 40 || g.BlockToolCalls != 60 || g.ChallengeEnumCalls != 6 || g.SensitiveToolBlockCalls != 5 ||
		!slices.Equal(g.SensitiveTools.values, []string{"export", "dump", "shell", "exec", "sql", "delete", "admin", "secret", "token"}) ||
		len(g.BlockedTools.values) != 0 {
		t.Fatal(g)
	}
	f := files["behaviors.json"]
	original := f.Data
	f.Data = bytes.ReplaceAll(f.Data, []byte(`"challenge_resource_reads": 20,`), nil)
	f.Data = bytes.ReplaceAll(f.Data, []byte(`"block_resource_reads": 40,`), nil)
	older, err := Compile(files)
	if err != nil || !reflect.DeepEqual(older.Behaviors().MCPGuard, g) {
		t.Fatal("old D11 section defaults", err)
	}
	f.Data = original
	base, _, ok := bytes.Cut(f.Data, []byte(",\n  \"d11_mcp_guard\""))
	if !ok {
		t.Fatal("missing built-in D11")
	}
	f.Data = append(base, '}')
	legacy, err := Compile(files)
	if err != nil || !reflect.DeepEqual(legacy.Behaviors().MCPGuard, g) {
		t.Fatal("legacy pack defaults", err)
	}
	if err := json.Unmarshal([]byte(`["other"]`), &g.SensitiveTools); err != nil {
		t.Fatal(err)
	}
	if blocked, sensitive := pack.MatchMCPTool("Sql_Export"); blocked || !sensitive {
		t.Fatal("snapshot mutated")
	}
}

func TestMCPGuardValidation(t *testing.T) {
	files := defaults(t)
	f := files["behaviors.json"]
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(f.Data, &doc); err != nil {
		t.Fatal(err)
	}
	original := doc["d11_mcp_guard"]
	patterns := make([]string, 129)
	for i := range patterns {
		patterns[i] = "tool_" + strconv.Itoa(i)
	}
	for _, tc := range []struct {
		key   string
		value any
		valid bool
	}{
		{"window", "1s", true}, {"window", "24h", true}, {"window", "999ms", false}, {"window", "25h", false},
		{"max_batch_size", 1, true}, {"max_batch_size", 0, false}, {"max_batch_size", -1, false},
		{"challenge_tool_calls", 0, false}, {"challenge_tool_calls", 60, false}, {"block_tool_calls", 29, false},
		{"challenge_resource_reads", 0, false}, {"challenge_resource_reads", 40, false}, {"block_resource_reads", 19, false}, {"block_resource_reads", 0, false},
		{"challenge_resource_reads", nil, true}, {"block_resource_reads", nil, true},
		{"challenge_enum_calls", 0, false}, {"sensitive_tool_block_calls", 0, false},
		{"unknown", 1, false}, {"blocked_tools", nil, false}, {"blocked_tools", []string{"my.tool-v2"}, true},
		{"sensitive_tools", []string{""}, false}, {"blocked_tools", []string{" "}, false},
		{"blocked_tools", []string{"Mixed"}, false}, {"sensitive_tools", []string{"foo", "foo"}, false},
		{"sensitive_tools", patterns[:128], true}, {"sensitive_tools", patterns, false},
		{"blocked_tools", patterns[:120], false}, {"blocked_tools", []string{strings.Repeat("a", 65)}, false},
		{"", nil, false}, {"", map[string]any{}, false},
	} {
		var guard map[string]any
		if err := json.Unmarshal(original, &guard); err != nil {
			t.Fatal(err)
		}
		value := tc.value
		if tc.key != "" {
			if tc.value == nil {
				delete(guard, tc.key)
			} else {
				guard[tc.key] = tc.value
			}
			value = guard
		}
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		doc["d11_mcp_guard"] = raw
		f.Data, err = json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Compile(files); (err == nil) != tc.valid {
			t.Errorf("%s=%v: expected valid=%t, got %v", tc.key, tc.value, tc.valid, err)
		}
	}
}

func TestCollectionKeysAndByteLimits(t *testing.T) {
	compile := func(fields string) (*Snapshot, error) {
		files := defaults(t)
		f := files["behaviors.json"]
		f.Data = bytes.Replace(f.Data, []byte(`"challenge_records":`), []byte(fields+`"challenge_records":`), 1)
		return Compile(files)
	}
	for _, fields := range []string{"", `"collection_keys":[],`, `"challenge_bytes":0,"block_bytes":0,`} {
		pack, err := compile(fields)
		if err != nil {
			t.Fatal(err)
		}
		e := pack.Behaviors().ExfilBudget
		if !slices.Equal(e.CollectionKeys, []string{"data", "items", "results", "records", "users", "customers", "orders", "accounts"}) || e.ChallengeBytes != 0 || e.BlockBytes != 0 {
			t.Fatal(e)
		}
	}
	pack, err := compile(`"collection_keys":["rows","invoices"],"challenge_bytes":100,"block_bytes":200,`)
	if err != nil {
		t.Fatal(err)
	}
	e := pack.Behaviors().ExfilBudget
	e.CollectionKeys[0] = "other"
	if pack.Behaviors().ExfilBudget.CollectionKeys[0] != "rows" || e.ChallengeBytes != 100 || e.BlockBytes != 200 {
		t.Fatal(e)
	}
	for _, fields := range []string{
		`"collection_keys":[""],`, `"collection_keys":["Rows"],`, `"collection_keys":[" row"],`,
		`"collection_keys":["rows "],`, `"collection_keys":["ro\u0000ws"],`, `"collection_keys":["rows","rows"],`,
		`"challenge_bytes":1,`, `"block_bytes":2,`, `"challenge_bytes":-1,"block_bytes":2,`,
		`"challenge_bytes":3,"block_bytes":3,`, `"challenge_bytes":4,"block_bytes":3,`,
	} {
		if _, err := compile(fields); err == nil {
			t.Error("accepted", fields)
		}
	}
	keys := make([]string, 65)
	for i := range keys {
		keys[i] = strconv.Itoa(i)
	}
	for _, n := range []int{64, 65} {
		data, err := json.Marshal(keys[:n])
		if err != nil {
			t.Fatal(err)
		}
		if _, err := compile(`"collection_keys":` + string(data) + ","); (err == nil) != (n == 64) {
			t.Fatal(n, err)
		}
	}
}

func TestExfilBudgetPolicy(t *testing.T) {
	for _, tc := range []struct{ fields, scope, warning string }{
		{``, "identity", "pow"},
		{`"block_scope":"","api_warning":"",`, "identity", "pow"},
		{`"block_scope":"identity","api_warning":"pow",`, "identity", "pow"},
		{`"block_scope":"route","api_warning":"observe",`, "route", "observe"},
		{`"block_scope":"Route",`, "", ""},
		{`"api_warning":"ignore",`, "", ""},
		{`"api_warning":null,`, "", ""},
		{`"block_scope":false,`, "", ""},
	} {
		files := defaults(t)
		b := files["behaviors.json"]
		const start = `"d10_exfil_budget": {`
		b.Data = bytes.Replace(b.Data, []byte(start), []byte(start+tc.fields), 1)
		p, err := compile(files, nil)
		if tc.scope == "" {
			if err == nil {
				t.Errorf("accepted %s", tc.fields)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if e := p.DetectorRules().ExfilBudget; e.BlockScope != tc.scope || e.APIWarning != tc.warning {
			t.Fatal(tc.fields, e)
		}
	}
}
