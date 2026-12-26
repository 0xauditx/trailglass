package rules

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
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
	if time.Duration(m.Window) != 5*time.Minute || m.MinDistinctFamilies != 3 || !m.RequireNonBrowserFamily || !m.ScannerPlusBrowserChallenge || m.Action != "challenge" {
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
