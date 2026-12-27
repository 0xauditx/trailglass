package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/0xauditx/trailglass/internal/history"
	"github.com/0xauditx/trailglass/internal/inspect"
	"github.com/0xauditx/trailglass/internal/live"
	"github.com/0xauditx/trailglass/internal/rules"
	"github.com/0xauditx/trailglass/internal/shield"
	embedded "github.com/0xauditx/trailglass/rules"
)

func TestInspectionRuntimePaths(t *testing.T) {
	file := filepath.Join(t.TempDir(), "runtime.json")
	if err := os.WriteFile(file, []byte(`{"graphql_paths":["/query"],"mcp_paths":["/tools"]}`), 0600); err != nil {
		t.Fatal(err)
	}
	c, err := live.New(live.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for _, cmd := range []string{"shield", "authorize"} {
		for _, tc := range []struct {
			flags    []string
			gql, mcp string
		}{
			{nil, "/query", "/tools"},
			{[]string{"--graphql-paths=/a,/b", "--mcp-paths=/c,/d"}, "/b", "/d"},
		} {
			cfg, _, err := runtimeFlags(cmd, append([]string{"--runtime-config", file}, tc.flags...))
			if err != nil {
				t.Fatal(err)
			}
			ec, err := edgeConfig(cfg)
			if err != nil {
				t.Fatal(err)
			}
			e, err := shield.NewEdge(ec, c)
			if err != nil {
				t.Fatal(err)
			}
			clear(ec.GraphQLPaths)
			clear(ec.MCPPaths)
			facts := func(path string) live.RequestFacts {
				r := httptest.NewRequest("POST", path, strings.NewReader(`{"jsonrpc":"2.0","method":"tools/list","query":"{ a:users(first:1){id} }"}`))
				r.Header.Set("Content-Type", "application/json")
				defer r.Body.Close()
				return e.Facts(r)
			}
			if f := facts(tc.gql + "?id=1"); !f.GraphQLRoute || f.GraphQLAliases != 1 || f.MCPDetected {
				t.Fatal(cmd, tc, f)
			}
			if f := facts(tc.mcp); f.GraphQLRoute || f.MCPEnumCalls != 1 || !f.MCPDetected {
				t.Fatal(cmd, tc, f)
			}
			for _, path := range []string{tc.mcp + "/other", tc.gql + "/other", strings.ToUpper(tc.mcp)} {
				if f := facts(path); f.GraphQLRoute || f.MCPDetected {
					t.Fatal("not an exact path", path)
				}
			}
		}
	}
}

func TestProxyGzipInspectionAndCustomResponse(t *testing.T) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := io.WriteString(gz, `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"read"}}`); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	wire := buf.Bytes()
	const response = `{"data":{"rows":[{},{}]},"errors":[{}]}`
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, err := io.ReadAll(r.Body)
		if err != nil || !bytes.Equal(wire, data) || r.Header.Get("Content-Encoding") != "gzip" || r.ContentLength != int64(len(wire)) {
			t.Error("upstream gzip changed", err)
		}
		w.Header().Set("Content-Type", "application/json")
		if _, err := io.WriteString(w, response); err != nil {
			t.Error(err)
		}
	}))
	defer origin.Close()
	dir := t.TempDir()
	raw, err := embedded.Builtin.ReadFile("behaviors.json")
	if err != nil {
		t.Fatal(err)
	}
	raw = bytes.Replace(raw, []byte(`"sensitive_keys":`), []byte(`"collection_keys":["rows"],"sensitive_keys":`), 1)
	if err := os.WriteFile(filepath.Join(dir, "behaviors.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	pack, err := rules.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	c, err := live.New(live.Options{Rules: pack, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	p, err := shield.New(origin.URL, shield.Config{Tenant: "test", MCPPaths: []string{"/tools"}, Rules: pack}, c)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	r := httptest.NewRequestWithContext(ctx, "POST", "/tools", bytes.NewReader(wire))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Content-Encoding", "gzip")
	w := httptest.NewRecorder()
	p.ServeHTTP(w, r)
	got := c.Profile().Routes
	if w.Code != 200 || w.Body.String() != response || len(got) != 1 || got[0].MaxBytes != int64(len(response)) || got[0].MaxRecords != 2 || got[0].CompleteResponses != 1 {
		t.Fatal(w.Code, got)
	}
}

func TestLearnTruncationThreshold(t *testing.T) {
	base := t.TempDir()
	raw, err := embedded.Builtin.ReadFile("behaviors.json")
	if err != nil {
		t.Fatal(err)
	}
	raw = bytes.Replace(raw, []byte(`"route_overrides": []`), []byte(`"challenge_bytes":100,"block_bytes":200,"route_overrides":[{"path_prefix":"/existing","challenge_records":5,"block_records":15,"challenge_pages":1,"block_pages":3,"challenge_bytes":400,"block_bytes":800}]`), 1)
	if err := os.WriteFile(filepath.Join(base, "behaviors.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "profile.json")
	profile := live.ProfileSnapshot{}
	for _, path := range []string{"/existing", "/unsafe", "/boundary", "/legacy"} {
		r := live.RouteProfile{RouteTemplate: path, Samples: 3, MaxRecords: 30, CompleteResponses: 3, TruncatedResponses: 1, SkippedResponses: 1}
		if path == "/boundary" {
			r.CompleteResponses = 4
		}
		if path == "/legacy" {
			r.CompleteResponses, r.TruncatedResponses = 0, 0
		}
		profile.Routes = append(profile.Routes, r)
	}
	if err := writeJSON(file, profile); err != nil {
		t.Fatal(err)
	}
	for _, allow := range []bool{false, true} {
		out := t.TempDir()
		args := []string{"--rules-dir", base, "--from-file", file, "--output", filepath.Join(out, "behaviors.json")}
		if allow {
			args = append(args, "--allow-truncated")
		}
		log, err := os.CreateTemp(t.TempDir(), "summary")
		if err != nil {
			t.Fatal(err)
		}
		func() {
			prev := os.Stderr
			os.Stderr = log
			defer func() { os.Stderr = prev; log.Close() }()
			if err := learnCommand(args); err != nil {
				t.Fatal(err)
			}
		}()
		summary, err := os.ReadFile(log.Name())
		if err != nil || !bytes.Contains(summary, []byte("WARNING >20% truncated")) || !bytes.Contains(summary, []byte("SKIPPED")) || !allow && !bytes.Contains(summary, []byte("--allow-truncated")) {
			t.Fatal(err, string(summary))
		}
		snap, err := rules.Load(out)
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]rules.Limits{}
		for _, o := range snap.Behaviors().ExfilBudget.RouteOverrides {
			got[o.PathPrefix] = o.Limits
		}
		_, unsafe := got["/unsafe"]
		if unsafe != allow || got["/boundary"].BlockRecords != 60 || got["/legacy"].BlockRecords != 60 || got["/boundary"].BlockBytes != 200 || got["/existing"].BlockBytes != 800 {
			t.Fatal(allow, got)
		}
		if allow && got["/existing"].BlockRecords != 60 || !allow && got["/existing"].BlockRecords != 15 {
			t.Fatal(allow, got)
		}
	}
}

func TestLearnInspectionQuality(t *testing.T) {
	for _, tc := range []struct {
		c, t, s uint64
		high    bool
	}{
		{4, 0, 1, false}, {3, 1, 1, false}, {3, 1, 2, true},
		{math.MaxUint64, math.MaxUint64, math.MaxInt64, false},
		{math.MaxUint64, math.MaxUint64, 1 << 63, true},
		{0, 0, 1, true},
	} {
		if got := highSkipping(live.RouteProfile{CompleteResponses: tc.c, TruncatedResponses: tc.t, SkippedResponses: tc.s}); got != tc.high {
			t.Fatal(tc, got)
		}
	}
	profile := live.ProfileSnapshot{Routes: []live.RouteProfile{
		{RouteTemplate: "/skip", Samples: 3, MaxRecords: 30, CompleteResponses: 4, SkippedResponses: 2},
		{RouteTemplate: "/both", Samples: 3, MaxRecords: 30, CompleteResponses: 3, TruncatedResponses: 1, SkippedResponses: 2},
		{RouteTemplate: "/legacy", Samples: 3, MaxRecords: 30, SkippedResponses: 100},
		{RouteTemplate: "/exact", Samples: 3, MaxRecords: 30, CompleteResponses: 4, SkippedResponses: 1},
	}}
	path := filepath.Join(t.TempDir(), "profile.json")
	if err := writeJSON(path, profile); err != nil {
		t.Fatal(err)
	}
	for _, flags := range [][]string{nil, {"--allow-skipped"}, {"--allow-truncated"}, {"--allow-truncated", "--allow-skipped"}} {
		out, diag := runCLI(t, 0, append([]string{"learn", "--from-file", path}, flags...)...)
		var doc rules.Behaviors
		if err := json.Unmarshal([]byte(out), &doc); err != nil {
			t.Fatal(err)
		}
		for _, s := range []string{"Quality: 1 high-truncation, 2 high-skipping", "inspection quality unknown", "WARNING >20% skipped", "WARNING >20% truncated"} {
			if !strings.Contains(diag, s) {
				t.Fatal(flags, diag)
			}
		}
		skip, trunc := slices.Contains(flags, "--allow-skipped"), slices.Contains(flags, "--allow-truncated")
		for route, want := range map[string]bool{"/skip": skip, "/both": skip && trunc, "/legacy": true, "/exact": true} {
			if got := slices.ContainsFunc(doc.ExfilBudget.RouteOverrides, func(o rules.RouteOverride) bool { return o.PathPrefix == route }); got != want {
				t.Fatal(route, flags, diag)
			}
		}
		if strings.Contains(diag, "--allow-skipped") == skip || strings.Contains(diag, "--allow-truncated") == trunc {
			t.Fatal(flags, diag)
		}
	}
}

func TestLearnSkippedChildRetainsBudget(t *testing.T) {
	base := t.TempDir()
	doc := embeddedPolicy(t)
	old := rules.Limits{ChallengeRecords: 90, BlockRecords: 180, ChallengePages: 9, BlockPages: 18, ChallengeBytes: 100, BlockBytes: 200}
	doc["d10_exfil_budget"].(map[string]any)["route_overrides"] = []rules.RouteOverride{{PathPrefix: "/existing", Limits: old}, {PathPrefix: "/safe/private", Limits: old}}
	if err := writeJSON(filepath.Join(base, "behaviors.json"), doc); err != nil {
		t.Fatal(err)
	}
	var profile live.ProfileSnapshot
	for _, path := range []string{"/new", "/new/inner", "/existing", "/safe", "/new/inner/export", "/existing/export", "/safe/private/export"} {
		r := live.RouteProfile{RouteTemplate: path, Samples: 3, MaxRecords: 10, CompleteResponses: 4}
		if strings.HasSuffix(path, "/export") {
			r.SkippedResponses = 2
		}
		profile.Routes = append(profile.Routes, r)
	}
	for range 2 {
		slices.Reverse(profile.Routes)
		file := filepath.Join(t.TempDir(), "profile.json")
		if err := writeJSON(file, profile); err != nil {
			t.Fatal(err)
		}
		out, diag := runCLI(t, 0, "learn", "--from-file", file, "--rules-dir", base)
		var result rules.Behaviors
		if err := json.Unmarshal([]byte(out), &result); err != nil {
			t.Fatal(err)
		}
		b := result.ExfilBudget
		if !strings.Contains(diag, "preserve skipped child") || !strings.Contains(diag, "1 calibrated, 6 skipped") || len(b.RouteOverrides) != 3 {
			t.Fatal(diag, b.RouteOverrides)
		}
		if prefix, _ := live.EffectiveLimitsForRoute("/new/inner/export", b); prefix != "" {
			t.Fatal(prefix)
		}
		if live.EffectiveLimits("/existing/export", b) != old || live.EffectiveLimits("/safe/private/export", b) != old || live.EffectiveLimits("/safe", b).BlockRecords != 20 {
			t.Fatal(b.RouteOverrides)
		}
	}
}

func TestShieldCollectionMode(t *testing.T) {
	const data = `{"hits":{"total":{"value":200},"hits":[{}]},"value":[{},{}]}`
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if _, err := io.WriteString(w, data); err != nil {
			t.Error(err)
		}
	}))
	defer origin.Close()
	var defaultHash string
	for _, keys := range [][]string{nil, {}, inspect.DefaultCollectionKeys()} {
		dir := t.TempDir()
		doc := embeddedPolicy(t)
		if keys != nil {
			doc["d10_exfil_budget"].(map[string]any)["collection_keys"] = keys
		}
		if err := writeJSON(filepath.Join(dir, "behaviors.json"), doc); err != nil {
			t.Fatal(err)
		}
		pack, err := rules.Load(dir)
		if err != nil {
			t.Fatal(err)
		}
		h := history.Project(pack)
		if keys == nil {
			defaultHash = h.CollectionHash
		}
		if h.InspectionVersion != "3" || (h.CollectionHash == defaultHash) != (len(keys) == 0) {
			t.Fatal("collection mode not reflected in history")
		}
		c, err := live.New(live.Options{Rules: pack, Timeout: time.Second})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		proxy, err := shield.New(origin.URL, shield.Config{Tenant: "test", Rules: pack}, c)
		if err != nil {
			t.Fatal(err)
		}
		defer proxy.Close()
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		w := httptest.NewRecorder()
		proxy.ServeHTTP(w, httptest.NewRequestWithContext(ctx, "GET", "/api/export", nil))
		cancel()
		want := 3
		if len(keys) != 0 {
			want = 0
		}
		got := c.Profile().Routes
		if w.Code != 200 || w.Body.String() != data || len(got) != 1 || got[0].MaxRecords != want {
			t.Fatal(keys, w.Code, got)
		}
	}
}
