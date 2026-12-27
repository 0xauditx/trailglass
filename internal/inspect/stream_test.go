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
		if b.charge != int64(expected) || calls != 0 || l.remaining.Load() != tc.budget-int64(expected) {
			t.Fatal(tc, b.charge, calls)
		}
		if n, err := io.CopyN(io.Discard, r.Body, int64(len(data)-1)); err != nil || n != int64(len(data)-1) || calls != 0 {
			t.Fatal(tc, n, err, calls)
		}
		if b.buf != nil || b.sse != nil || b.charge != 0 || l.remaining.Load() != tc.budget {
			t.Fatal(tc, "prefix retained after saturation")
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
		{"text/csv; header=present", "\ufeff\n,email\n1,2", 1, 1, 0, false},
		{"text/csv; header=absent", "\ufeff\n, \nemail,phone\n1,2", 2, 0, 0, false},
		{`text/csv; HEADER="AbSeNt"; foo=bar`, "\ufeff\"email\",phone\r\n\"a\nb\",2", 2, 0, 0, false},
		{"text/csv; header=absent", "email\nsecond", 1, 0, 8, true},
		{"application/ndjson", "{\"email\":1}\n{\"phone\":2}more", 1, 1, 23, true},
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

func TestOpenStreamsReturnBudget(t *testing.T) {
	const limit = 64
	l := NewLimiter(2 * limit)
	opt := Options{MaxBytes: limit, Limiter: l}
	streams := []struct {
		media, prefix string
		b             *body
		got           Summary
		calls         int
	}{
		{media: "application/x-ndjson", prefix: "{\"email\":1}\n"},
		{media: "text/event-stream", prefix: "data: [{\"email\":1}]\n\n"},
	}
	const tail = "data: [{\"phone\":2}]\n\n"
	var wg sync.WaitGroup
	for i := range streams {
		s := &streams[i]
		s.prefix += strings.Repeat(" ", limit-len(s.prefix))
		r := response([]byte(s.prefix + tail))
		r.Header.Set("Content-Type", s.media)
		WrapBody(r, opt, func(got Summary) { s.got = got; s.calls++ })
		s.b = r.Body.(*body)
		defer s.b.Close()
	}
	if l.remaining.Load() != 0 {
		t.Fatal("expected both streams to reserve their prefixes")
	}
	for _, s := range streams {
		wg.Add(1)
		go func() {
			defer wg.Done()
			buf := make([]byte, limit+1)
			if _, err := io.ReadFull(s.b, buf); err != nil || string(buf) != s.prefix+tail[:1] {
				t.Error(s.media, "prefix changed", err)
			}
		}()
	}
	wg.Wait()
	if l.remaining.Load() != 2*limit || streams[0].calls != 0 || streams[1].calls != 0 {
		t.Fatal("open streams retained budget or reported prematurely")
	}

	// Both reservations must be available before either follow-up finishes.
	var next [2]io.ReadCloser
	var results [2]Summary
	for i := range next {
		r := response([]byte("[1]"))
		WrapBody(r, opt, func(got Summary) { results[i] = got })
		next[i] = r.Body
	}
	for _, r := range next {
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer r.Close()
			if _, err := io.Copy(io.Discard, r); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	for _, got := range results {
		if got != (Summary{RecordCount: 1, BytesObserved: 3}) {
			t.Fatal("follow-up skipped or miscounted", got)
		}
	}
	for i := range streams {
		s := &streams[i]
		// End one at Close and the other at EOF.
		if i == 0 {
			if _, err := io.CopyN(io.Discard, s.b, int64(len(tail)-1)); err != nil {
				t.Fatal(err)
			}
		} else if _, err := io.Copy(io.Discard, s.b); err != nil {
			t.Fatal(err)
		}
		if err := s.b.Close(); err != nil {
			t.Fatal(err)
		}
		s.b.Finish()
		want := Summary{BytesObserved: limit + int64(len(tail)), Truncated: true, RecordCount: 1, SensitiveKeyHits: 1, SensitiveFieldDensity: 1}
		if s.calls != 1 || s.got != want || l.remaining.Load() != 2*limit {
			t.Fatal(s.media, s.calls, s.got, l.remaining.Load())
		}
	}
}

func TestSSEByteReads(t *testing.T) {
	const first = "\ufeffdata: {\"jsonrpc\":\"2.0\",\r\ndata: \"result\":{\"items\":[{\"email\":1}]}}\r\n\r\n"
	const middle = "data: [{\"password\":1},]\n\ndata: [DONE]\n\n: ping\r\n\r\n"
	const last = "data: [{\"EMAIL\":2},{\"phone\":3}]\n\n"
	for _, doc := range []string{first + middle + last, "\ufeffdata: sample\r\n\r\n" + middle} {
		r := response([]byte(doc))
		r.Header.Set("Content-Type", "text/event-stream")
		r.Header.Set("Content-Encoding", "identity")
		var got Summary
		calls := 0
		WrapBody(r, Options{}, func(s Summary) { calls++; got = s })
		defer r.Body.Close()
		b := r.Body.(*body)
		var buf [1]byte
		for i := 0; i < len(doc); i++ {
			if n, err := b.Read(buf[:]); n != 1 || err != nil || buf[0] != doc[i] || calls != 0 {
				t.Fatal(i, n, err, calls)
			}
			if i+1 == len(first) && strings.HasPrefix(doc, first) {
				if b.sse.records != 1 || b.sse.distinct != 1 || b.sse.buf != nil || b.sse.dec != nil || b.buf != nil {
					t.Fatal("first event not consumed immediately")
				}
			}
		}
		want := Summary{BytesObserved: int64(len(doc)), SkippedReason: "sse"}
		if strings.HasPrefix(doc, first) {
			want = Summary{BytesObserved: int64(len(doc)), RecordCount: 3, SensitiveKeyHits: 2, SensitiveFieldDensity: 0.5}
		}
		if b.sse.records != want.RecordCount || b.sse.distinct != want.SensitiveKeyHits {
			t.Fatal("incorrect live counts", b.sse.records, b.sse.distinct)
		}
		if _, err := b.Read(buf[:]); err != io.EOF || calls != 1 || got != want {
			t.Fatal(err, calls, got)
		}
	}
}

func TestSSEBudgetRelease(t *testing.T) {
	const frame = "data: [0,1]\n\n"
	exact := strings.Repeat(frame, maxTokens/4)
	for _, tc := range []struct {
		prefix, tail string
		count        int
		truncated    bool
	}{
		{exact, frame, maxTokens / 2, true},
		{strings.TrimSuffix(exact, "\n\n") + "\r\n\r", "\n", maxTokens / 2, false},
		{frame + "data: " + strings.Repeat("[", maxDepth+1) + strings.Repeat("]", maxDepth+1) + "\n\n", frame, 2, true},
	} {
		r := response([]byte(tc.prefix + tc.tail))
		r.Header.Set("Content-Type", "text/event-stream")
		l := NewLimiter(defaultBytes)
		var got Summary
		WrapBody(r, Options{Limiter: l}, func(s Summary) { got = s })
		defer r.Body.Close()
		if _, err := io.CopyN(io.Discard, r.Body, int64(len(tc.prefix))); err != nil || l.remaining.Load() != defaultBytes || got != (Summary{}) {
			t.Fatal("frame budget not returned immediately", err, got)
		}
		want := Summary{RecordCount: tc.count, Truncated: tc.truncated, BytesObserved: int64(len(tc.prefix) + len(tc.tail))}
		if _, err := io.Copy(io.Discard, r.Body); err != nil || got != want {
			t.Fatal(err, got, want)
		}
	}
}

func TestExactPrefixEOF(t *testing.T) {
	for _, tc := range []struct {
		media, doc string
	}{
		{"text/csv", "id\n1"},
		{"text/csv; header=absent", "\ufeffemail"},
		{"application/ndjson", "{}"},
		{"application/x-ndjson", "{}\r"},
		{"text/event-stream", "data: [1]"},
		{"text/event-stream", "data: [1]\n"},
	} {
		for _, gzip := range []bool{false, true} {
			prefix := []byte(tc.doc)
			if gzip {
				prefix = compress(t, tc.doc)
			}
			for _, tail := range []string{"", "x"} {
				r := response(append(slices.Clone(prefix), tail...))
				r.Header.Set("Content-Type", tc.media)
				budget := int64(len(prefix))
				if gzip {
					r.Header.Set("Content-Encoding", "gzip")
					budget += defaultDecompressed
				}
				l := NewLimiter(budget)
				var got Summary
				WrapBody(r, Options{MaxBytes: len(prefix), Limiter: l}, func(s Summary) { got = s })
				defer r.Body.Close()
				if _, err := io.CopyN(io.Discard, r.Body, int64(len(prefix))); err != nil || l.remaining.Load() != budget || got != (Summary{}) {
					t.Fatal(tc, gzip, err, got, l.remaining.Load())
				}
				want := Summary{BytesObserved: int64(len(prefix) + len(tail)), RecordCount: 1}
				if tail != "" {
					want.Truncated = true
					want.RecordCount = 0
					if tc.media == "text/event-stream" {
						want.SkippedReason = "sse"
					}
				}
				if _, err := io.Copy(io.Discard, r.Body); err != nil || got != want || l.remaining.Load() != budget {
					t.Fatal(tc, gzip, err, got, want)
				}
			}
		}
	}
}

func TestScopedEnvelopes(t *testing.T) {
	const envelope = `{"value":[{"items":[1,2]},{}],"hits":{"total":{"value":10000},"hits":[{"_source":{"orders":[1,2]}}]}}`
	for _, tc := range []struct {
		data string
		opt  Options
		want int
	}{
		{envelope, Options{}, 3},
		{`{"hits":{"total":{"value":[1,2,3]},"hits":[{},{}]}}`, Options{}, 2},
		{`{"@odata.context":"test","value":[{},{}]}`, Options{}, 2},
		{`{"metadata":{"value":[1,2]}}`, Options{}, 0},
		{`{"metrics":[{"value":[1,2]}]}`, Options{}, 0},
		{`{"meta":{"hits":{"hits":[1]}},"other":{"hits":[1]},"hits":[1]}`, Options{}, 0},
		{`{"items":[{"hits":{"hits":[1,2]},"value":[1]}]}`, Options{}, 1},
		{envelope, Options{CollectionKeys: []string{"rows"}}, 0},
		{`{"value":[1],"hits":{"hits":[1]}}`, Options{CollectionKeys: DefaultCollectionKeys()}, 0},
		{envelope, Options{CollectionKeys: DefaultCollectionKeys(), DefaultCollectionMode: true}, 3},
		{`{"metadata":{"value":[1,2]}}`, Options{CollectionKeys: []string{"value"}}, 2},
	} {
		if got := ScanJSON([]byte(tc.data), tc.opt); got.Truncated || got.RecordCount != tc.want {
			t.Errorf("%s: %+v, want %d", tc.data, got, tc.want)
		}
	}
}

func TestGzipExactLimit(t *testing.T) {
	const doc = "[1,2] "
	wire := compress(t, doc)
	for _, limit := range []int{len(doc) - 1, len(doc), len(doc) + 1} {
		budget := int64(len(wire) + limit)
		l := NewLimiter(budget)
		opt := Options{MaxBytes: len(wire), MaxDecompressedBytes: limit, Limiter: l}
		got := forward(t, wire, "gzip", opt)
		if got.Truncated != (limit < len(doc)) || got.RecordCount != 2 || l.remaining.Load() != budget {
			t.Fatal(limit, got, l.remaining.Load())
		}
	}
	wire[len(wire)-1] ^= 1
	if got := forward(t, wire, "gzip", Options{MaxDecompressedBytes: len(doc)}); !got.Truncated {
		t.Fatal("trailer error missed", got)
	}
}

func TestNDJSONEarlyClose(t *testing.T) {
	const doc = "{}\n{\"email\":1}"
	for _, limit := range []int{len(doc), len(doc) + 1} {
		r := response([]byte(doc))
		r.Header.Set("Content-Type", "application/ndjson")
		l := NewLimiter(int64(limit))
		var got Summary
		WrapBody(r, Options{MaxBytes: limit, Limiter: l}, func(s Summary) { got = s })
		if _, err := io.ReadFull(r.Body, make([]byte, len(doc))); err != nil {
			t.Fatal(err)
		}
		if err := r.Body.Close(); err != nil {
			t.Fatal(err)
		}
		if !got.Truncated || got.RecordCount != 1 || got.SensitiveKeyHits != 0 || l.remaining.Load() != int64(limit) {
			t.Fatal(limit, got, l.remaining.Load())
		}
	}
}
