package shield

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/0xauditx/trailglass/internal/enforce"
)

func TestProxyStreamableMCPExfiltration(t *testing.T) {
	// Reach the default D10 block threshold only after both events arrive.
	first := "event: message\n" + `data: {"jsonrpc":"2.0","id":1,"result":{"customers":[` +
		strings.Repeat(`{"email":"a"},`, 249) + `{"email":"b"}]}}` + "\n\n"
	last := `data: {"jsonrpc":"2.0","id":2,"result":` + "\r\n" + `data: {"items":[` +
		strings.Repeat(`{"phone":"1"},`, 249) + `{"phone":"2"}]}}` + "\r\n\r\ndata: [DONE]\n\n"
	for _, enc := range []string{"identity", "gzip"} {
		t.Run(enc, func(t *testing.T) {
			wire, split := []byte(first+last), len(first)
			if enc == "gzip" {
				var buf bytes.Buffer
				z := gzip.NewWriter(&buf)
				if _, err := io.WriteString(z, first); err != nil {
					t.Fatal(err)
				}
				if err := z.Flush(); err != nil {
					t.Fatal(err)
				}
				split = buf.Len()
				if _, err := io.WriteString(z, last); err != nil {
					t.Fatal(err)
				}
				if err := z.Close(); err != nil {
					t.Fatal(err)
				}
				wire = buf.Bytes()
			}

			release := make(chan struct{})
			var forwarded atomic.Int32
			c, _, server := fixture(t, enforce.ModeEnforce, func(w http.ResponseWriter, r *http.Request) {
				forwarded.Add(1)
				w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
				w.Header().Set("Content-Encoding", enc)
				if _, err := w.Write(wire[:split]); err != nil {
					t.Error(err)
					return
				}
				w.(http.Flusher).Flush()
				select {
				case <-release:
					if _, err := w.Write(wire[split:]); err != nil {
						t.Error(err)
					}
				case <-r.Context().Done():
				}
			})
			call := func() *http.Response {
				t.Helper()
				req, err := http.NewRequestWithContext(t.Context(), "POST", server.URL+"/mcp",
					strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_catalog"}}`))
				if err != nil {
					t.Fatal(err)
				}
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Accept", "application/json, text/event-stream")
				req.Header.Set("Accept-Encoding", enc)
				req.Header.Set("Mcp-Protocol-Version", "2025-03-26")
				req.AddCookie(&http.Cookie{Name: "sid", Value: "reader"})
				resp, err := server.Client().Do(req)
				if err != nil {
					t.Fatal(err)
				}
				return resp
			}
			resp := call()
			defer resp.Body.Close()
			chunk := make([]byte, split)
			if _, err := io.ReadFull(resp.Body, chunk); err != nil || resp.StatusCode != 200 || !bytes.Equal(chunk, wire[:split]) {
				t.Fatal("first event delayed or changed", resp.StatusCode, err)
			}
			if c.Snapshot().Counters["d10_responses"] != 0 {
				t.Fatal("stream reported before EOF")
			}
			close(release)
			if rest, err := io.ReadAll(resp.Body); err != nil || !bytes.Equal(rest, wire[split:]) {
				t.Fatal("remaining stream changed", err)
			}
			next := call()
			defer next.Body.Close()
			if next.StatusCode != http.StatusForbidden || forwarded.Load() != 1 {
				t.Fatal("follow-up escaped D10", next.StatusCode, forwarded.Load())
			}
			s := c.Snapshot()
			if s.Counters["d10_records_inspected"] != 500 || s.Counters["d10_sensitive_key_hits"] != 2 ||
				s.D10ResponsesSkipped["sse"] != 0 || len(s.ActiveBlocks) != 1 || s.ActiveBlocks[0].Reason != enforce.ExfilBlock {
				t.Fatal("incorrect D10 observation", s.Counters, s.ActiveBlocks)
			}
		})
	}
}
