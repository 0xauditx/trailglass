package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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
		r := live.RouteProfile{RouteTemplate: path, Samples: 3, MaxRecords: 30, CompleteResponses: 3, TruncatedResponses: 1, SkippedResponses: 100}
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
