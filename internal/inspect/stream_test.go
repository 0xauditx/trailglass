package inspect

import (
	"bytes"
	"context"
	"io"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
)

func TestConfiguredCollectionKeys(t *testing.T) {
	for _, tc := range []struct {
		doc   string
		count int
	}{
		{`{"invoices":[{},{}]}`, 2},
		{`{"data":{"rows":[{"invoices":[1,2]},{}]}}`, 2},
		{`{"data":{"users":{"nodes":[{},{}],"edges":[{}]}}}`, 2},
		{`{"errors":[{},{}],"links":[{}],"items":[{}]}`, 0},
		{`{"rows":[{"rows":[1,2]}],"INVOICES":[{}]}`, 2},
	} {
		got := ScanJSON([]byte(tc.doc), Options{CollectionKeys: []string{"invoices", "rows"}})
		if got.RecordCount != tc.count || got.Truncated {
			t.Fatal(tc, got)
		}
	}
	if s := ScanJSON([]byte(`{"items":[1]}`), Options{CollectionKeys: []string{}}); s.RecordCount != 1 {
		t.Fatal(s)
	}
}

func TestStreamingBytesBeyondPrefix(t *testing.T) {
	data := []byte(`[{},{"big":"` + strings.Repeat("x", 1<<20) + `"}]`)
	for _, tc := range []struct {
		media, enc, reason string
		budget             int64
	}{
		{"application/json", "", "", defaultBytes},
		{"text/plain", "", "non_json", defaultBytes},
		{"application/json", "br", "unsupported_encoding", defaultBytes},
		{"text/event-stream", "", "sse", defaultBytes},
		{"text/event-stream", "", "global_budget_exceeded", 0},
		{"application/json", "", "global_budget_exceeded", 0},
	} {
		l := NewLimiter(tc.budget)
		r := response(data)
		r.Header.Set("Content-Type", tc.media)
		r.Header.Set("Content-Encoding", tc.enc)
		var got Summary
		var calls int
		WrapBody(r, Options{Limiter: l}, func(s Summary) { calls++; got = s })
		b := r.Body.(*body)
		expected := defaultBytes
		if tc.reason != "" && tc.reason != "sse" {
			expected = 0
		}
		if cap(b.buf) != expected || calls != 0 || l.remaining.Load() != tc.budget-int64(expected) {
			t.Fatal(tc, cap(b.buf), calls)
		}
		if n, err := io.CopyN(io.Discard, r.Body, int64(len(data)-1)); err != nil || n != int64(len(data)-1) || cap(b.buf) != expected || calls != 0 {
			t.Fatal(tc, n, err, calls)
		}
		if _, err := io.Copy(io.Discard, r.Body); err != nil {
			t.Fatal(err)
		}
		if err := r.Body.Close(); err != nil {
			t.Fatal(err)
		}
		if calls != 1 || got.BytesObserved != int64(len(data)) || got.SkippedReason != tc.reason || got.Truncated != (expected != 0) || l.remaining.Load() != tc.budget {
			t.Fatal(tc, got, calls)
		}
	}
}

func checkSSE(t *testing.T, doc string, gzip bool, opt Options, want Summary) {
	t.Helper()
	data := []byte(doc)
	budget := int64(defaultBytes)
	if gzip {
		data = compress(t, doc)
		budget += defaultDecompressed
	}
	opt.Limiter = NewLimiter(budget)
	r := response(data)
	r.Header.Set("Content-Type", "text/event-stream; charset=utf-8")
	if gzip {
		r.Header.Set("Content-Encoding", "gzip")
	}
	var got Summary
	calls := 0
	WrapBody(r, opt, func(s Summary) { calls++; got = s })
	defer r.Body.Close()
	if opt.Limiter.remaining.Load() != 0 || calls != 0 {
		t.Fatal("missing prefix reservation or premature report")
	}
	wire, err := io.ReadAll(r.Body)
	if err != nil || !bytes.Equal(wire, data) {
		t.Fatal("stream changed", err)
	}
	want.BytesObserved = int64(len(data))
	if calls != 1 || got != want || opt.Limiter.remaining.Load() != budget {
		t.Fatalf("gzip=%t: got %+v, want %+v, calls=%d, remaining=%d", gzip, got, want, calls, opt.Limiter.remaining.Load())
	}
}

func TestSSEFrames(t *testing.T) {
	const messages = "\ufeffevent: message\r\n" +
		`data: {"jsonrpc":"2.0","id":1,"result":{"customers":[{"email":"a"},{"email":"b"}]}}` + "\r\n\r\n" +
		": heartbeat\n\ndata: sample\n\nid: 2\n" +
		`data:{"jsonrpc":"2.0","id":2,"result":` + "\n: comment\n" +
		`data:  {"items":[{"phone":"123"},{"EMAIL":"c"}]}}` + "\n\ndata: [DONE]\n\n"
	for _, tc := range []struct {
		name, doc string
		opt       Options
		want      Summary
	}{
		{"text", "data: sample\n\n", Options{}, Summary{SkippedReason: "sse"}},
		{"heartbeat", ": ping\r\rdata:\r\rdata: [DONE]\r\r", Options{}, Summary{SkippedReason: "sse"}},
		{"rpc", messages, Options{}, Summary{RecordCount: 4, SensitiveKeyHits: 2, SensitiveFieldDensity: 4.0 / 12}},
		{"array", "data: [1,2]\r\rdata:[3]\r\r", Options{}, Summary{RecordCount: 3}},
		{"wrappers", `data: {"result":{"content":[{},{}],"contents":[{}]}}` + "\n\n", Options{}, Summary{}},
		{"configured", `data: {"result":{"content":[{"private":1}],"items":[{"email":2},{}]}}`,
			Options{CollectionKeys: []string{"content"}, SensitiveKeys: []string{"private"}},
			Summary{RecordCount: 1, SensitiveKeyHits: 1, SensitiveFieldDensity: 0.2}},
		{"invalid", `data: [{"email":1}] trailing` + "\n\ndata: [\n\n", Options{}, Summary{SkippedReason: "sse"}},
		{"mixed", `data: [{"email":1},]` + "\n\ndata: [1]\n\n", Options{}, Summary{RecordCount: 1}},
		{"join with newline", "data: [1\ndata: 2]\n\n", Options{}, Summary{SkippedReason: "sse"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, gzip := range []bool{false, true} {
				checkSSE(t, tc.doc, gzip, tc.opt, tc.want)
			}
		})
	}
}

func TestSSEPrefixClipping(t *testing.T) {
	const first = "data: [1]\n\ndata: [{\"email\":1}]\r\n\r\n"
	for _, gzip := range []bool{false, true} {
		limit := defaultBytes
		if gzip {
			limit = defaultDecompressed
		}
		// The final JSON array fits exactly, but its event delimiter is clipped.
		const last = `data: [{"phone":2}]`
		doc := first + ":" + strings.Repeat("x", limit-len(first)-len(last)-2) + "\n" + last + "\n\n"
		checkSSE(t, doc, gzip, Options{}, Summary{Truncated: true, RecordCount: 2, SensitiveKeyHits: 1, SensitiveFieldDensity: 1})
		checkSSE(t, first+"data: [1,"+strings.Repeat(" ", limit)+"2]\n\n", gzip, Options{},
			Summary{Truncated: true, RecordCount: 2, SensitiveKeyHits: 1, SensitiveFieldDensity: 1})
	}
}

func TestSSEScannerLimits(t *testing.T) {
	const frame = "data: [0,1]\n\n" // Four tokens per event.
	exact := strings.Repeat(frame, maxTokens/4)
	checkSSE(t, exact, false, Options{}, Summary{RecordCount: maxTokens / 2})
	checkSSE(t, exact+frame, false, Options{}, Summary{RecordCount: maxTokens / 2, Truncated: true})
	deep := "data: " + strings.Repeat("[", maxDepth+1) + strings.Repeat("]", maxDepth+1) + "\n\n"
	checkSSE(t, frame+deep+frame, false, Options{}, Summary{RecordCount: 2, Truncated: true})
}

func TestDelimitedResponses(t *testing.T) {
	for _, tc := range []struct {
		media, doc         string
		count, hits, limit int
		truncated          bool
	}{
		{"text/csv", "\ufeff Email ,Phone,email\r\n\"a\nb\",b,c\r\n\n,,\n , ,\n1,2,3", 2, 2, 0, false},
		{"text/csv", "email,id\none,1\ntwo,2\n", 1, 1, 18, true},
		{"text/csv", "phone\n\"broken", 0, 1, 0, true},
		{"application/x-ndjson", "{\"email\":1,\"items\":[{},{}]}\n\n{\"meta\":{\"PHONE\":2,\"email\":3}}", 2, 2, 0, false},
		{"application/ndjson", "{\"email\":1}\n{\"phone\":2}\n", 1, 1, 19, true},
		{"application/x-ndjson", "{}\n[]\n{} {}\n{\"token\":1}\n{", 2, 1, 0, true},
	} {
		for _, gzip := range []bool{false, true} {
			data := []byte(tc.doc)
			opt := Options{MaxBytes: tc.limit}
			if gzip {
				data = compress(t, tc.doc)
				opt = Options{MaxDecompressedBytes: tc.limit}
			}
			r := response(data)
			r.Header.Set("Content-Type", tc.media+"; charset=utf-8")
			if gzip {
				r.Header.Set("Content-Encoding", "gzip")
			}
			var got Summary
			WrapBody(r, opt, func(s Summary) { got = s })
			wire, err := io.ReadAll(r.Body)
			if err != nil || !bytes.Equal(wire, data) {
				t.Fatal(err, "modified response")
			}
			if err := r.Body.Close(); err != nil {
				t.Fatal(err)
			}
			if got.BytesObserved != int64(len(data)) || got.RecordCount != tc.count || got.SensitiveKeyHits != tc.hits || got.Truncated != tc.truncated || got.SkippedReason != "" {
				t.Fatal(tc, gzip, got)
			}
		}
	}
}

func TestGzipRequestsAndReplay(t *testing.T) {
	const item = `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"Read"}}`
	batch := "[" + item + "," + item + `,{"jsonrpc":"2.0","method":"tools/list"}]`
	query := "{ " + strings.Repeat("a: users(first:1){id} ", 40) + "}"
	large := "[" + item + "," + strings.Repeat(" ", maxDecompressedRequestBytes) + item + "]"
	broken := compress(t, batch)
	broken[len(broken)-1] ^= 1
	for _, tc := range []struct {
		path, media           string
		raw                   []byte
		limit                 int
		truncated             bool
		aliases, tools, enums int
	}{
		{"/query", "application/graphql", compress(t, query), 0, false, 40, 0, 0},
		{"/query", "application/json", compress(t, `{"query":"`+query+`"}`), 0, false, 40, 0, 0},
		{"/tools", "application/json", compress(t, batch), 0, false, 0, 2, 1},
		{"/tools", "application/json", compress(t, large), 0, true, 0, 1, 0},
		{"/tools", "application/json", compress(t, batch), 5, true, 0, 0, 0},
		{"/tools", "application/json", []byte("invalid"), 0, true, 0, 0, 0},
		{"/tools", "application/json", broken, 0, true, 0, 2, 1},
	} {
		for _, unknown := range []bool{true, false} {
			src := &tracked{Reader: bytes.NewReader(tc.raw)}
			r := httptest.NewRequest("POST", tc.path, src)
			if !unknown {
				r.ContentLength = int64(len(tc.raw))
			}
			r.Header.Set("Content-Type", tc.media)
			r.Header.Set("Content-Encoding", "GZip")
			l := NewLimiter(1 << 20)
			got := InspectRequestWithOptions(r, RequestOptions{MaxBodyBytes: tc.limit, GraphQLPaths: []string{"/query"}, MCPPaths: []string{"/tools"}, Limiter: l}, nil)
			if got.GraphQLAliases != tc.aliases || got.MCPTruncated != tc.truncated || got.MCPToolCalls != tc.tools || got.MCPEnumCalls != tc.enums || got.MCPBatchSize != tc.tools+tc.enums || l.remaining.Load() != 1<<20 {
				t.Fatal(tc.path, unknown, got)
			}
			if tc.tools > 0 && (!slices.Equal(got.MCPToolNames, []string{"read"}) || !slices.Equal(got.MCPToolCounts, []int{tc.tools})) {
				t.Fatal(got)
			}
			data, err := io.ReadAll(r.Body)
			if err != nil || !bytes.Equal(data, tc.raw) || src.closes != 0 {
				t.Fatal("gzip replay failed", err)
			}
			if err := r.Body.Close(); err != nil || src.closes != 1 {
				t.Fatal("close", err)
			}
		}
	}
}

func TestGzipTransportErrorAndLimiter(t *testing.T) {
	raw := compress(t, `{"jsonrpc":"2.0","method":"tools/list"}`)
	for _, budget := range []int64{0, 1 << 20} {
		src := io.MultiReader(bytes.NewReader(raw), terminalReader{context.Canceled})
		r := httptest.NewRequest("POST", "/mcp", src)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Content-Encoding", "gzip")
		orig := r.Body
		l := NewLimiter(budget)
		got := InspectRequestWithOptions(r, RequestOptions{Limiter: l}, nil)
		if !got.MCPTruncated || (r.Body == orig) != (budget == 0) || l.remaining.Load() != budget {
			t.Fatal(got)
		}
		data, err := io.ReadAll(r.Body)
		if err != context.Canceled || !bytes.Equal(data, append(slices.Clone(raw), "[{}]"...)) {
			t.Fatal("lost original error or data", err)
		}
		r.Body.Close()
	}
}

func TestConcurrentGzipReservations(t *testing.T) {
	data := compress(t, `{"jsonrpc":"2.0","method":"tools/list"}`)
	const budget = defaultPeek + maxDecompressedRequestBytes
	l := NewLimiter(budget)
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := httptest.NewRequest("POST", "/mcp", bytes.NewReader(data))
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Content-Encoding", "gzip")
			got := InspectRequestWithOptions(r, RequestOptions{Limiter: l}, nil)
			if !got.MCPTruncated && got.MCPEnumCalls != 1 {
				t.Error(got)
			}
			b, err := io.ReadAll(r.Body)
			if err != nil || !bytes.Equal(b, data) {
				t.Error("replay", err)
			}
			r.Body.Close()
		}()
	}
	wg.Wait()
	if l.remaining.Load() != budget {
		t.Fatal("reservation leak")
	}
}
