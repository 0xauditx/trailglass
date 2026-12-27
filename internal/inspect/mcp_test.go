package inspect

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

func TestMCPBusinessRecords(t *testing.T) {
	rows := "[" + strings.Repeat(`{"email":1,"items":[1,2]},`, 499) + `{"email":2}]`
	wrapped := `{"value":` + rows + `}`
	quote := func(s string) string {
		b, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	block := func(s string) string { return `{"text":` + quote(s) + `,"type":"text"}` }
	content := func(s string) string { return `"content":[` + block(s) + `]` }
	resource := func(m, s string) string { return `{"mimeType":` + quote(m) + `,"text":` + quote(s) + `}` }
	contents := func(m, s string) string { return `"contents":[` + resource(m, s) + `]` }
	structured := `"structuredContent":` + wrapped
	csv := strings.Repeat("a,1\n", 500)
	ndjson := strings.Repeat("{\"email\":1}\n", 500)
	for _, tc := range []struct {
		name, fields  string
		records, hits int
		truncated     bool
	}{
		{"structured", structured, 500, 1, false},
		{"text array", content(" \n" + rows), 500, 1, false},
		{"text object", content(wrapped), 500, 1, false},
		{"dual", structured + "," + content(wrapped), 500, 1, false},
		{"mirror first", content(wrapped) + "," + structured, 500, 1, false},
		{"ignore malformed mirror", content("[{\"phone\":0},") + "," + structured, 500, 1, false},
		{"null", `"structuredContent":null,` + content(rows), 500, 1, false},
		{"hits", content(`{"hits":{"hits":` + rows + `}}`), 500, 1, false},
		{"graphql", `"structuredContent":{"nodes":[1,2],"edges":[{},{}]}`, 2, 0, false},
		{"resource JSON", contents("application/json", wrapped), 500, 1, false},
		{"resource vendor", contents("Application/demo+JSON; charset=utf-8", rows), 500, 1, false},
		{"ndjson", contents("application/x-ndjson", ndjson), 500, 1, false},
		{"ndjson alias", contents("application/ndjson", ndjson), 500, 1, false},
		{"clipped ndjson", contents("application/ndjson", ndjson+"{"), 500, 1, true},
		{"CSV", contents("text/csv", "email,id\n"+csv), 500, 1, false},
		{"CSV absent", contents("text/csv; HEADER=AbsEnt", csv), 500, 0, false},
		{"embedded", `"content":[{"resource":` + resource("text/csv", "email,id\n"+csv) + `,"type":"resource"}]`, 500, 1, false},
		{"embedded no MIME", `"content":[{"type":"resource","resource":{"text":"[1]"}}]`, 0, 0, false},
		{"plain", `"content":[{"type":"text","text":"hello"},{"type":"text","text":""},{"type":"image","data":"x"},{"type":"audio","data":"x"},{"type":"resource_link","text":"[1]"}]`, 0, 0, false},
		{"empty", `"content":[]`, 0, 0, false},
		{"unknown", `"contents":[{"text":"[1]"},{"mimeType":"application/json","blob":"AA=="},{"mimeType":"text/plain","text":"[2]"},{"mimeType":"text/markdown","text":"[3]"}]`, 0, 0, false},
		{"malformed", content(`[{"phone":1},{`), 1, 1, true},
		{"nested trailing junk", contents("application/json", "[1] junk"), 1, 0, true},
		{"invalid declared JSON", contents("application/json", "bad"), 0, 0, true},
		{"mixed", `"content":[` + block("[1,2]") + "," + block(`{"orders":[{"phone":1}]}`) + `]`, 3, 1, false},
		{"depth limit", content(strings.Repeat("[", 29) + strings.Repeat("]", 29)), 0, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := `{"jsonrpc":"2.0","id":1,"result":{` + tc.fields + `}}`
			checkMCPWire(t, doc, tc.records, tc.hits, tc.truncated)
		})
	}
}

func checkMCPWire(t *testing.T, doc string, records, hits int, truncated bool) {
	t.Helper()
	for _, stream := range []bool{false, true} {
		for _, gzip := range []bool{false, true} {
			media, body := "application/json", doc
			if stream {
				media = "text/event-stream"
				body = "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\n\nevent: message\ndata: " + strings.Replace(doc, `"result":`, "\"result\":\r\ndata: ", 1) + "\r\n\r\n"
			}
			data, budget := []byte(body), int64(defaultBytes)
			if gzip {
				data = compress(t, body)
				budget += defaultDecompressed
			}
			r := response(data)
			r.Header.Set("Content-Type", media)
			if gzip {
				r.Header.Set("Content-Encoding", "gzip")
			}
			if stream {
				r.Body = io.NopCloser(iotest.HalfReader(bytes.NewReader(data)))
			}
			l := NewLimiter(budget)
			var got Summary
			WrapBody(r, Options{Limiter: l}, func(s Summary) { got = s })
			wire, err := io.ReadAll(r.Body)
			if closeErr := r.Body.Close(); err != nil || closeErr != nil || !bytes.Equal(wire, data) || l.remaining.Load() != budget {
				t.Fatal("wire or reservation changed", err, closeErr)
			}
			if got.Truncated != truncated || got.RecordCount != records || got.SensitiveKeyHits != hits || got.SkippedReason != "" || got.BytesObserved != int64(len(wire)) {
				t.Errorf("stream=%t gzip=%t got %+v want records=%d hits=%d truncated=%t", stream, gzip, got, records, hits, truncated)
			}
		}
	}
}

func TestMCPClippedPrefix(t *testing.T) {
	padding := strings.Repeat("x", defaultDecompressed+1)
	for _, doc := range []string{
		`{"jsonrpc":"2.0","result":{"content":[{"type":"text","text":"[{\"email\":1},{\"id\":\"` + padding + `\"}]"}]}}`,
		`{"jsonrpc":"2.0","result":{"contents":[{"mimeType":"application/json","text":"[{\"email\":1},{\"id\":\"` + padding + `\"}]"}]}}`,
		`{"jsonrpc":"2.0","result":{"structuredContent":{"items":[{"email":1},{"id":"` + padding + `"}]}}}`,
		`{"jsonrpc":"2.0","result":{"contents":[{"mimeType":"text/csv","text":"email\na\n` + padding + `"}]}}`,
	} {
		checkMCPWire(t, doc, 1, 1, true)
	}
}

func TestMCPEnvelopeGate(t *testing.T) {
	const fields = `"content":[{"type":"text","text":"[1,2]"}],"contents":[{"mimeType":"application/json","text":"[3]"}]`
	for _, doc := range []string{
		"{" + fields + "}", `{"result":{` + fields + `}}`, `{"jsonrpc":"1.0","result":{` + fields + `}}`,
		`{"jsonrpc":"2.0","method":"notifications/progress","result":{` + fields + `}}`,
		`{"jsonrpc":"2.0","error":{},"result":{` + fields + `}}`,
		`{"meta":{"jsonrpc":"2.0"},"result":{` + fields + `}}`, `{"jsonrpc":"2.0","result":[{` + fields + `}]}`,
	} {
		if got := ScanJSON([]byte(doc), Options{}); got.RecordCount != 0 || got.Truncated {
			t.Fatal(doc, got)
		}
		if got := ScanJSON([]byte(doc), Options{CollectionKeys: []string{"content", "contents"}}); got.RecordCount != 2 || got.Truncated {
			t.Fatal(doc, got)
		}
	}
	const reordered = `{"result":{"content":[{"text":"{\"rows\":[1,2],\"value\":[3]}","type":"text"}]},"jsonrpc":"2.0"}`
	if got := ScanJSON([]byte(reordered), Options{CollectionKeys: []string{"rows"}}); got.RecordCount != 2 || got.Truncated {
		t.Fatal(got)
	}
}

func TestMCPTokenBudget(t *testing.T) {
	// Nine tokens precede the blocks. Each block costs six tokens plus
	// its array delimiters. The second array is cut before its closing ']'.
	block := `{"type":"text","text":"[` + strings.Repeat("1,", maxTokens/2-1) + `1]"}`
	doc := `{"jsonrpc":"2.0","id":1,"result":{"content":[` + block + "," + block + `]}}`
	const want = maxTokens - 9 - 2*6 - 3
	if got := ScanJSON([]byte(doc), Options{}); !got.Truncated || got.RecordCount != want {
		t.Fatal(got)
	}
	const progress = "data: " + `{"jsonrpc":"2.0","method":"notifications/progress"}` + "\n\n"
	checkSSE(t, progress+"data: "+doc+"\n\n", false, Options{}, Summary{Truncated: true, RecordCount: want - 6})

	// Both NDJSON resources draw from the same budget as the outer JSON.
	entry := `{"mimeType":"application/ndjson","text":"` + strings.Repeat(`{}\n`, maxTokens/4) + `"}`
	resources := `{"jsonrpc":"2.0","id":1,"result":{"contents":[` + entry + "," + entry + `]}}`
	if got := ScanJSON([]byte(resources), Options{}); !got.Truncated || got.RecordCount != (maxTokens-9-2*6)/2 {
		t.Fatal(got)
	}
}

// Exercise the same transport bytes across read boundaries, including a
// prefix that fills exactly at the end of a read before EOF is known.
func checkChunkedSummary(t *testing.T, media, wire string, limit int) Summary {
	t.Helper()
	var want Summary
	for _, size := range []int{len(wire), 1, 7, 64, 4096} {
		resp := response([]byte(wire))
		resp.Header.Set("Content-Type", media)
		limiter := NewLimiter(int64(limit))
		var got Summary
		calls := 0
		WrapBody(resp, Options{MaxBytes: limit, Limiter: limiter}, func(s Summary) {
			got = s
			calls++
		})
		var forwarded bytes.Buffer
		buf := make([]byte, size)
		for {
			n, err := resp.Body.Read(buf)
			forwarded.Write(buf[:n])
			if err != nil {
				if err != io.EOF {
					t.Error(err)
				}
				break
			}
		}
		if err := resp.Body.Close(); err != nil {
			t.Fatal(err)
		}
		if forwarded.String() != wire || calls != 1 || got.BytesObserved != int64(len(wire)) || limiter.remaining.Load() != int64(limit) {
			t.Fatalf("chunk %d limit %d: forwarding, callback or limiter mismatch: %+v", size, limit, got)
		}
		if size == len(wire) {
			want = got
		} else if got != want {
			t.Fatalf("chunk %d limit %d: %+v, want %+v", size, limit, got, want)
		}
	}
	return want
}

func TestStreamChunkBoundaries(t *testing.T) {
	padding := strings.Repeat("x", 5000)
	doc := `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"[{\"email\":1},{\"id\":\"` + padding + `\"}]"}]}}`
	preamble := "\xef\xbb\xbf: keepalive\r\ndata: [{\"phone\":1}]\r\n\r\nevent: message\r\n"
	for _, tc := range []struct {
		name, media, wire string
		complete, clipped int
	}{
		{"SSE", "text/event-stream", preamble + "data: [{\"email\":\"" + padding + "\"}]", 2, 1},
		{"MCP JSON", "application/json", doc, 2, 1},
		{"MCP SSE", "text/event-stream", preamble + "data: " + strings.Replace(doc, `"result":`, "\"result\":\r\ndata: ", 1) + "\r\n\r\n", 3, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, limit := range []int{len(tc.wire) + 1, len(tc.wire), 4096, 4097} {
				want := tc.complete
				if limit < len(tc.wire) {
					want = tc.clipped
				}
				got := checkChunkedSummary(t, tc.media, tc.wire, limit)
				if got.Truncated != (limit < len(tc.wire)) || got.RecordCount != want || got.SkippedReason != "" {
					t.Fatalf("limit %d: %+v", limit, got)
				}
			}
		})
	}
}

func TestMCPEscapedMembersAndClippedText(t *testing.T) {
	const prefix = `{"json\u0072pc":"2.0","re\u0073ult":{"meta":{"structuredContent":{}},"a\"b":"}\\","con\u0074ent":[{"type":"text","te\u0078t":"[{\"email\":1},{\"id\":\"`
	const tail = `\u0061\\\\b\"}]"}]}}`
	doc := prefix + tail
	if got := checkChunkedSummary(t, "application/json", doc, len(doc)); got.Truncated || got.RecordCount != 2 || got.SensitiveKeyHits != 1 {
		t.Fatal(got)
	}
	// Include cuts immediately after a backslash and inside a Unicode escape.
	for cut := len(prefix); cut < len(prefix)+11; cut++ {
		got := checkChunkedSummary(t, "application/json", doc, cut)
		if !got.Truncated || got.RecordCount != 1 || got.SensitiveKeyHits != 1 {
			t.Fatal(cut, got)
		}
	}
	const dual = `{"jsonrpc":"2.0","result":{"content":[{"type":"text","text":"[1,2]"}],"structured\u0043ontent":{"items":[1]},"extra\u0061":true}}`
	for _, cut := range []int{strings.Index(dual, `\u0043`) + 1, strings.Index(dual, `\u0061`) + 4} {
		want := 2
		if cut > strings.Index(dual, "items") {
			want = 1
		}
		if got := checkChunkedSummary(t, "application/json", dual, cut); !got.Truncated || got.RecordCount != want {
			t.Fatal(cut, got)
		}
	}
}
