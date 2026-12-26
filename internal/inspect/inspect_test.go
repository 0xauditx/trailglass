package inspect

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func TestScanJSON(t *testing.T) {
	for _, tc := range []struct {
		data          string
		records, hits int
		truncated     bool
	}{
		{`[1,"s",null,[],{},true]`, 6, 0, false},
		{`{"items":[{"Email":1,"phone":2},{"EMAIL":2}]}`, 2, 2, false},
		{`{"data":{"customers":{"edges":[{"node":{"email":"x","orders":[{},{}]}},{"node":{"email":"y"}}]}}}`, 2, 1, false},
		{`{"data":{"users":{"nodes":[{"id":1},{"id":2}]},"orders":{"edges":[{"node":{}}]}}}`, 3, 0, false},
		{`{"data":{"users":{"edges":[{"node":{"id":1}}],"nodes":[{"id":1}]}}}`, 1, 0, false},
		{`{"data":{"users":{"edges":[{"node":{}},{"node":`, 1, 0, true},
		{`{"data":[{"items":[{},{}]}],"meta":[1,2,3]}`, 1, 0, false},
		{`{"records":[1],"results":[2],"accounts":[3],"users":[4],"orders":[5]}`, 5, 0, false},
		{`{"data":{"id":7,"email":1},"tags":[1,2]}`, 0, 1, false},
		{`[{},{"id":1`, 1, 0, true}, {`{"items":[1,2,`, 2, 0, true}, {`[] []`, 0, 0, true}, {`bad`, 0, 0, true},
	} {
		got := ScanJSON([]byte(tc.data), Options{})
		if got.RecordCount != tc.records || got.SensitiveKeyHits != tc.hits || got.Truncated != tc.truncated {
			t.Errorf("%s: %+v", tc.data, got)
		}
	}
	got := ScanJSON([]byte(`[{"key":1,"email":2},{"KEY":3,"email":4}]`), Options{SensitiveKeys: []string{"Key"}})
	if got.SensitiveKeyHits != 1 || got.SensitiveFieldDensity != 0.5 {
		t.Fatal(got)
	}
	for _, n := range []int{32, 33} {
		data := strings.Repeat("[", n) + strings.Repeat("]", n)
		if got := ScanJSON([]byte(data), Options{}); got.Truncated != (n > 32) {
			t.Fatal(n, got)
		}
	}
	data := "[" + strings.Repeat("0,", maxTokens) + "1]"
	if got := ScanJSON([]byte(data), Options{}); !got.Truncated || got.RecordCount != maxTokens-1 {
		t.Fatal(got)
	}
}

func compress(t *testing.T, s string) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	if _, err := io.WriteString(w, s); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func response(data []byte) *http.Response {
	return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json; charset=utf-8"}}, Body: io.NopCloser(bytes.NewReader(data))}
}

func forward(t *testing.T, data []byte, enc string, opt Options) Summary {
	t.Helper()
	r := response(data)
	r.Header.Set("Content-Encoding", enc)
	var summary Summary
	calls := 0
	WrapBody(r, opt, func(s Summary) { summary = s; calls++ })
	got, err := io.ReadAll(r.Body)
	if err != nil || !bytes.Equal(got, data) || calls != 1 {
		t.Fatal(err, len(got), calls)
	}
	if err := r.Body.Close(); err != nil || calls != 1 {
		t.Fatal(err, calls)
	}
	return summary
}

func TestBoundedResponses(t *testing.T) {
	data := `[{"password":1},{"email":2}]`
	for _, enc := range []string{"", "identity", "GZip"} {
		wire := []byte(data)
		if enc == "GZip" {
			wire = compress(t, data)
		}
		if got := forward(t, wire, enc, Options{}); got.RecordCount != 2 || got.SensitiveKeyHits != 2 || got.Truncated {
			t.Fatal(got)
		}
	}
	bomb := compress(t, `[{},{"x":"`+strings.Repeat("x", 2<<20)+`"},{}]`)
	if got := forward(t, bomb, "gzip", Options{}); !got.Truncated || got.RecordCount != 1 {
		t.Fatal(got)
	}
	if got := forward(t, compress(t, data), "gzip", Options{MaxDecompressedBytes: 18}); !got.Truncated || got.RecordCount != 1 {
		t.Fatal(got)
	}
	if got := forward(t, bomb, "gzip", Options{MaxBytes: 5}); !got.Truncated || got.RecordCount != 0 {
		t.Fatal(got)
	}
	if got := forward(t, []byte(`[{},{"large":"`+strings.Repeat("a", 65536)+`"}]`), "", Options{}); got.RecordCount != 1 || !got.Truncated {
		t.Fatal(got)
	}
	if got := forward(t, []byte(`[1]`), "identity", Options{MaxBytes: 3}); got.Truncated || got.RecordCount != 1 {
		t.Fatal(got)
	}
}

func TestSkips(t *testing.T) {
	for _, tc := range []struct {
		method                      string
		status                      int
		media, enc, upgrade, reason string
	}{
		{"HEAD", 200, "application/json", "", "", "head"},
		{"GET", 101, "application/json", "", "", "upgrade"},
		{"GET", 200, "application/json", "", "websocket", "upgrade"},
		{"GET", 204, "application/json", "", "", "no_body"},
		{"GET", 304, "application/json", "", "", "no_body"},
		{"GET", 200, "text/event-stream; charset=utf-8", "", "", "sse"},
		{"GET", 200, "application/octet-stream", "", "", "non_json"},
		{"GET", 200, "text/plain+json", "", "", "non_json"},
		{"GET", 200, "application/json", "br", "", "unsupported_encoding"},
		{"GET", 200, "application/json", "zstd", "", "unsupported_encoding"},
		{"GET", 200, "application/json", "gzip, identity", "", "unsupported_encoding"},
	} {
		r := response(nil)
		orig := r.Body
		r.Request = httptest.NewRequest(tc.method, "/", nil)
		r.StatusCode = tc.status
		r.Header.Set("Content-Type", tc.media)
		r.Header.Set("Content-Encoding", tc.enc)
		r.Header.Set("Upgrade", tc.upgrade)
		calls := 0
		WrapBody(r, Options{}, func(s Summary) {
			calls++
			if s.SkippedReason != tc.reason {
				t.Errorf("%+v: %+v", tc, s)
			}
		})
		immediate := tc.reason == "head" || tc.reason == "upgrade" || tc.reason == "no_body"
		if (r.Body == orig) != immediate || (calls == 1) != immediate {
			t.Fatal(tc)
		}
		r.Body.Close()
		if calls != 1 {
			t.Fatal(tc, calls)
		}
	}
}

type tracked struct {
	io.Reader
	closes int
	err    error
}

func (b *tracked) Close() error { b.closes++; return b.err }

func TestBudgetAndEarlyClose(t *testing.T) {
	l := NewLimiter(4)
	opt := Options{MaxBytes: 4, Limiter: l}
	r := response(nil)
	r.Header.Set("Content-Type", "application/problem+json")
	src := &tracked{Reader: strings.NewReader("[{},{}]"), err: errors.New("close failed")}
	r.Body = src
	calls := 0
	WrapBody(r, opt, func(s Summary) {
		calls++
		if !s.Truncated || s.RecordCount != 1 || l.remaining.Load() != 4 {
			t.Error(s)
		}
	})
	if n, err := r.Body.Read(make([]byte, 3)); n != 3 || err != nil || calls != 0 {
		t.Fatal(n, err, calls)
	}
	if got := forward(t, []byte("[1]"), "", opt); got.SkippedReason != "global_budget_exceeded" {
		t.Fatal(got)
	}
	if n, err := r.Body.Read(make([]byte, 1)); n != 1 || err != nil || calls != 0 || l.remaining.Load() != 4 {
		t.Fatal(n, err, calls, l.remaining.Load())
	}
	if got := forward(t, []byte("[1]"), "", opt); got.SkippedReason != "" || got.RecordCount != 1 {
		t.Fatal(got)
	}
	for range 2 {
		if err := r.Body.Close(); err != src.err {
			t.Fatal(err)
		}
	}
	if src.closes != 1 || calls != 1 {
		t.Fatal(src.closes, calls)
	}
	if got := forward(t, []byte("[1]"), "", opt); got.RecordCount != 1 || got.Truncated {
		t.Fatal(got)
	}
}

func TestGzipBudgetAndFinish(t *testing.T) {
	const budget = defaultBytes + defaultDecompressed
	l := NewLimiter(budget)
	r := response(compress(t, "[1]"))
	r.Header.Set("Content-Encoding", "gzip")
	var calls int
	WrapBody(r, Options{Limiter: l}, func(s Summary) {
		calls++
		if !s.Truncated || l.remaining.Load() != budget {
			t.Error(s)
		}
	})
	if l.remaining.Load() != 0 {
		t.Fatal("expanded prefix not reserved")
	}
	r.Body.(interface{ Finish() }).Finish()
	if _, err := io.Copy(io.Discard, r.Body); err != nil {
		t.Fatal(err)
	}
	if err := r.Body.Close(); err != nil || calls != 1 {
		t.Fatal(err, calls)
	}
	got := forward(t, compress(t, "[1]"), "gzip", Options{Limiter: l})
	if got.RecordCount != 1 || got.Truncated || l.remaining.Load() != budget {
		t.Fatal(got)
	}
}

type terminalReader struct{ err error }

func (r terminalReader) Read(p []byte) (int, error) { return copy(p, "[{}]"), r.err }

func TestReadAndClose(t *testing.T) {
	for _, err := range []error{io.EOF, context.Canceled} {
		r := response(nil)
		r.Body = io.NopCloser(terminalReader{err})
		var calls atomic.Int32
		WrapBody(r, Options{}, func(s Summary) {
			calls.Add(1)
			if s.Truncated != (err != io.EOF) || s.RecordCount != 1 {
				t.Error(s)
			}
			r.Body.Close()
		})
		buf := make([]byte, 4)
		if n, e := r.Body.Read(buf); n != 4 || e != err || string(buf) != "[{}]" || calls.Load() != 1 {
			t.Fatal(n, e, calls.Load())
		}
		r.Body.Close()
		if calls.Load() != 1 {
			t.Fatal(calls.Load())
		}
	}
}

func TestConcurrentClose(t *testing.T) {
	l := NewLimiter(64)
	var calls atomic.Int32
	var wg sync.WaitGroup
	for range 32 {
		r := response([]byte("[1]"))
		WrapBody(r, Options{Limiter: l, MaxBytes: 8}, func(Summary) { calls.Add(1) })
		wg.Add(2)
		go func() { defer wg.Done(); io.Copy(io.Discard, r.Body) }()
		go func() { defer wg.Done(); r.Body.Close() }()
	}
	wg.Wait()
	if l.remaining.Load() != 64 || calls.Load() != 32 {
		t.Fatal(l.remaining.Load(), calls.Load())
	}
}

func TestPagination(t *testing.T) {
	read := func(query string) RequestSignals {
		return InspectRequest(httptest.NewRequest("GET", "/?"+query, nil), 0)
	}
	a := read("cursor=private-value&limit=25&page=1")
	if a.PageSize != 25 || len(a.PaginationStep) != 64 || strings.Contains(a.PaginationStep, "private-value") || !reflect.DeepEqual(a, read("limit=25&page=1&cursor=private-value&ignored=1")) || reflect.DeepEqual(a, read("cursor=private-value&limit=25&page=2")) {
		t.Fatal(a)
	}
	for _, key := range []string{"after", "page", "offset", "cursor", "page_size", "per_page", "limit"} {
		if read(key+"=10").PaginationStep == "" {
			t.Fatal(key)
		}
	}
	if read("per_page=-1&page_size=33&limit=x").PageSize != 33 || !reflect.DeepEqual(read("other=1"), RequestSignals{}) {
		t.Fatal("unexpected pagination")
	}
}

func TestGraphQL(t *testing.T) {
	for _, tc := range []struct {
		query   string
		intro   bool
		aliases int
	}{
		{`query Get($n: Int) { one: users(first:$n) {id} two : users (first: 2){id} __schema {types{name}} }`, true, 2},
		{`{ info: __type(name:"User") {name} }`, true, 1},
		{"{ users(filter:{name:\"__schema fake: user(\"}) # __type bad: users(\n { __typename } }", false, 0},
		{`{ echo(text:"""__schema fake: user(""") { name } }`, false, 0},
		{`{ __schema: users(limit:1) { id } }`, false, 1},
	} {
		for _, media := range []string{"application/graphql", "application/json"} {
			body := tc.query
			if media == "application/json" {
				data, err := json.Marshal(map[string]any{"query": body, "variables": map[string]string{"query": "{ __schema }"}})
				if err != nil {
					t.Fatal(err)
				}
				body = string(data)
			}
			src := &tracked{Reader: strings.NewReader(body)}
			r := httptest.NewRequest("POST", "/api/GraphQL", src)
			r.Header.Set("Content-Type", media+"; charset=UTF-8")
			got := InspectRequest(r, 0)
			if got.GraphQLIntrospection != tc.intro || got.GraphQLAliases != tc.aliases {
				t.Errorf("%s: %+v", body, got)
			}
			forwarded, err := io.ReadAll(r.Body)
			if err != nil || string(forwarded) != body || src.closes != 0 {
				t.Fatal("body changed")
			}
			r.Body.Close()
			if src.closes != 1 {
				t.Fatal("lost Close")
			}
		}
	}
}

func TestBoundedPeek(t *testing.T) {
	prefix := `{"variables":{"query":"{ __schema }"},"query":"{ a: users(x:1) }",`
	body := prefix + `"extra":"` + strings.Repeat("a", 20000) + `"}`
	orig := strings.NewReader(body)
	r := httptest.NewRequest("POST", "/gql", orig)
	r.Header.Set("Content-Type", "application/json")
	if !reflect.DeepEqual(InspectRequest(r, 0), RequestSignals{}) || orig.Len() != len(body) {
		t.Fatal("unexpected peek")
	}
	got := InspectRequestWithPaths(r, len(prefix), []string{"/gql"})
	if got.GraphQLAliases != 1 || got.GraphQLIntrospection || orig.Len() != len(body)-len(prefix) {
		t.Fatal(got, orig.Len())
	}
	forwarded, err := io.ReadAll(r.Body)
	if err != nil || string(forwarded) != body {
		t.Fatal("lost tail")
	}
	r.Body.Close()
	r = httptest.NewRequest("POST", "/graphql", terminalReader{context.Canceled})
	r.Header.Set("Content-Type", "application/graphql")
	InspectRequest(r, 16)
	data, err := io.ReadAll(r.Body)
	if err != context.Canceled || string(data) != "[{}]" {
		t.Fatal(string(data), err)
	}
	r.Body.Close()
}

func TestMCPRequest(t *testing.T) {
	const body = " \n" + `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"Db_Export","arguments":{"name":"private","method":"tools/list"}}}` + "\r\n"
	for _, tc := range []struct{ path, header string }{
		{"/api/McP/v1", ""}, {"/JSONRPC", ""}, {"/v1/Rpc", ""}, {"/Messages", ""},
		{"/other", "MCP-Protocol-Version"}, {"/other", "Mcp-Session-Id"},
	} {
		src := &tracked{Reader: strings.NewReader(body)}
		r := httptest.NewRequest("POST", tc.path, src)
		r.Header.Set("Content-Type", "Application/JSON; charset=UTF-8")
		if tc.header != "" {
			r.Header.Set(tc.header, "example")
		}
		got := InspectRequest(r, 0)
		if !got.MCPDetected || got.MCPTruncated || got.MCPBatchSize != 1 || got.MCPToolCalls != 1 || got.MCPEnumCalls != 0 ||
			!slices.Equal(got.MCPToolNames, []string{"db_export"}) || !slices.Equal(got.MCPToolCounts, []int{1}) {
			t.Fatal(tc, got)
		}
		data, err := json.Marshal(got)
		if err != nil || bytes.Contains(data, []byte("db_export")) || strings.Contains(fmt.Sprint(got), "private") {
			t.Fatal("unexpected MCP data retained or serialized", err)
		}
		forwarded, err := io.ReadAll(r.Body)
		if err != nil || string(forwarded) != body || src.closes != 0 {
			t.Fatal("damaged request", err)
		}
		if err := r.Body.Close(); err != nil || src.closes != 1 {
			t.Fatal("close not forwarded", err)
		}
	}
}

func TestMCPBatch(t *testing.T) {
	const body = `[
		{"jsonrpc":"2.0","method":"tools/call","params":{"name":"READ.one"}},
		{"jsonrpc":"2.0","method":"tools/call","params":{"name":"read.one"}},
		{"jsonrpc":"2.0","method":"tools/call","params":{"name":"write-two"}},
		{"jsonrpc":"2.0","method":"tools/list"},
		{"jsonrpc":"2.0","method":"resources/list"},
		{"jsonrpc":"2.0","method":"prompts/list"},
		{"jsonrpc":"2.0","method":"prompts/get","params":{"name":"private_prompt"}},
		{"jsonrpc":"1.0","method":"prompts/get"},
		{"jsonrpc":"2.0","method":"ping","params":[1]},
  {"jsonrpc":"2.0","method":"resources/read","params":{"uri":"demo://catalog"}},
  {"jsonrpc":"2.0","method":"resources/read"},
  {"jsonrpc":"1.0","method":"resources/read"},
		{"jsonrpc":"1.0","method":"tools/call"},
		{"method":"tools/call"}, null, 1, {},
		{"jsonrpc":"2.0","id":1,"result":{}},
		{"jsonrpc":"2.0","method":"tools/call","params":{"arguments":{"name":"hidden"}}}
	]`
	r := httptest.NewRequest("POST", "/rpc", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	got := InspectRequest(r, 0)
	if !got.MCPDetected || got.MCPTruncated || got.MCPBatchSize != 11 || got.MCPResourceReads != 3 || got.MCPToolCalls != 4 || got.MCPEnumCalls != 3 ||
		!slices.Equal(got.MCPToolNames, []string{"read.one", "write-two"}) || !slices.Equal(got.MCPToolCounts, []int{2, 1}) {
		t.Fatal(got)
	}
	data, err := io.ReadAll(r.Body)
	if err != nil || string(data) != body {
		t.Fatal("batch changed", err)
	}
}

func TestMCPBoundedNames(t *testing.T) {
	var items []string
	add := func(name string) {
		items = append(items, fmt.Sprintf(`{"jsonrpc":"2.0","method":"tools/call","params":{"name":%q}}`, name))
	}
	add(strings.Repeat("x", 65))
	add("unsafe\nname")
	add(strings.Repeat("X", 64))
	for i := range 15 {
		add(fmt.Sprintf("read_%d", i))
	}
	add("READ_0")
	add("Denied")
	add("SQL_export")
	r := httptest.NewRequest("POST", "/mcp", strings.NewReader("["+strings.Join(items, ",")+"]"))
	r.Header.Set("Content-Type", "application/json")
	got := InspectRequestWithTools(r, 0, nil, func(name string) (bool, bool) {
		return name == "denied", strings.Contains(name, "sql")
	})
	if len(got.MCPToolNames) != 16 || got.MCPToolCalls != len(items) || len(got.MCPToolNames[0]) != 64 ||
		got.MCPToolCounts[1] != 2 || !got.MCPOverflowBlocked || got.MCPOverflowSensitive != 1 {
		t.Fatal(got)
	}
	for _, name := range got.MCPToolNames {
		if len(name) > 64 || strings.Contains(name, "\n") || name != strings.ToLower(name) {
			t.Fatal("unbounded or unsafe name")
		}
	}
}

func TestMCPSkip(t *testing.T) {
	const body = `{"jsonrpc":"2.0","method":"tools/list"}`
	for _, tc := range []struct{ method, path, media, enc string }{
		{"POST", "/api/users?target=/mcp", "application/json", ""},
		{"PUT", "/mcp", "application/json", ""},
		{"POST", "/mcp", "text/plain", ""},
		{"POST", "/rpc", "application/graphql", ""},
		{"POST", "/messages", "application/json", "br"},
	} {
		reader := strings.NewReader(body)
		r := httptest.NewRequest(tc.method, tc.path, reader)
		r.Header.Set("Content-Type", tc.media)
		r.Header.Set("Content-Encoding", tc.enc)
		orig := r.Body
		if got := InspectRequest(r, 0); !reflect.DeepEqual(got, RequestSignals{}) || r.Body != orig || reader.Len() != len(body) {
			t.Fatal("unexpected peek", tc, got)
		}
	}
	for _, body := range []string{"", "null", "bad", "[]", `{"jsonrpc":"2.0"}`, `{"method":"tools/call"}`,
		`{"jsonrpc":"2.0","method":42}`, body + " {}", "[" + body + ",", `{"params":` + body + "}"} {
		r := httptest.NewRequest("POST", "/mcp", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		if got := InspectRequest(r, 0); !reflect.DeepEqual(got, RequestSignals{}) {
			t.Fatal("invalid request counted", got)
		}
		data, err := io.ReadAll(r.Body)
		if err != nil || string(data) != body {
			t.Fatal("invalid request changed", err)
		}
	}
}

func TestMCPPeekBound(t *testing.T) {
	const item = `{"jsonrpc":"2.0","method":"tools/list"}`
	const prefix = "[" + item + `,{"jsonrpc":"2.0","method":"tools/call","params":{"arguments":"`
	for _, unknown := range []bool{false, true} {
		for _, clipped := range []bool{false, true} {
			body := item + strings.Repeat(" ", defaultPeek-len(item))
			if clipped {
				body = prefix + strings.Repeat("x", defaultPeek) + `"}}]`
			}
			reader := strings.NewReader(body)
			r := httptest.NewRequest("POST", "/rpc", reader)
			if unknown {
				r.ContentLength = -1
			}
			r.Header.Set("Content-Type", "application/json")
			got := InspectRequest(r, defaultPeek*2)
			if got.MCPTruncated != clipped || got.MCPBatchSize != 1 || got.MCPEnumCalls != 1 || got.MCPToolCalls != 0 {
				t.Fatal(unknown, clipped, got)
			}
			want := defaultPeek
			if unknown && clipped {
				want++
			}
			if len(body)-reader.Len() != want {
				t.Fatal("peek limit", reader.Len())
			}
			data, err := io.ReadAll(r.Body)
			if err != nil || string(data) != body {
				t.Fatal("lost tail", err)
			}
		}
	}
	r := httptest.NewRequest("POST", "/mcp", terminalReader{context.Canceled})
	r.Header.Set("Content-Type", "application/json")
	InspectRequest(r, 0)
	if data, err := io.ReadAll(r.Body); err != context.Canceled || string(data) != "[{}]" {
		t.Fatal("lost transport failure", err)
	}
}

func TestGraphQLGET(t *testing.T) {
	const query = "{ a: users { id } b: user(id: 1) { id } __schema { types { name } } }"
	for _, tc := range []struct {
		path, text     string
		limit, aliases int
		introspection  bool
	}{
		{"/GraphQL", query, 0, 2, true},
		{"/custom", query, 0, 2, true},
		{"/Custom", query, 0, 0, false},
		{"/graphql", query, 18, 1, false},
		{"/graphql", strings.Repeat(" ", defaultPeek) + query, 0, 0, false},
		{"/graphql", "{ search(q: \"__schema\") }", 0, 0, false},
	} {
		r := httptest.NewRequest("GET", tc.path+"?limit=5&query="+url.QueryEscape(tc.text), nil)
		got := InspectRequestWithPaths(r, tc.limit, []string{"/custom"})
		if got.GraphQLAliases != tc.aliases || got.GraphQLIntrospection != tc.introspection || got.PageSize != 5 || got.MCPDetected {
			t.Errorf("%s limit=%d: %+v", tc.path, tc.limit, got)
		}
	}
}
