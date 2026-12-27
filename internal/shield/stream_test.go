package shield

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/inspect"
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

func TestProxyOpenSSEReturnsInspectionBudget(t *testing.T) {
	const limit = 64 << 10
	const frame = "data: [{\"email\":1}]\r\n\r\n"
	prefix := frame + ":" + strings.Repeat("x", limit) + "\n\n"
	const tail = "data: [{\"phone\":2}]\n\n"
	const follow = "[{\"token\":1}]"
	release := make(chan struct{})
	c, p, server := fixture(t, enforce.ModeShadow, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/follow" {
			w.Header().Set("Content-Type", "application/json")
			if _, err := io.WriteString(w, follow); err != nil {
				t.Error(err)
			}
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		if _, err := io.WriteString(w, prefix); err != nil {
			t.Error(err)
			return
		}
		w.(http.Flusher).Flush()
		select {
		case <-release:
			if _, err := io.WriteString(w, tail); err != nil {
				t.Error(err)
			}
		case <-r.Context().Done():
		}
	})
	p.edge.cfg.InspectLimiter = inspect.NewLimiter(limit)
	resp, err := server.Client().Get(server.URL + "/stream")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	buf := make([]byte, len(prefix))
	if _, err := io.ReadFull(resp.Body, buf); err != nil || string(buf) != prefix {
		t.Fatal("stream prefix changed", err)
	}
	if status, _, body := get(t, server, "/follow", "reader", ""); status != http.StatusOK || body != follow {
		t.Fatal(status, body)
	}
	check := func(want uint64) {
		t.Helper()
		s := c.Snapshot()
		if s.Counters["d10_responses"] != want || s.Counters["d10_records_inspected"] != want ||
			s.Counters["d10_sensitive_key_hits"] != want || s.D10ResponsesSkipped["global_budget_exceeded"] != 0 {
			t.Fatal(s.Counters, s.D10ResponsesSkipped)
		}
	}
	check(1)
	close(release)
	if rest, err := io.ReadAll(resp.Body); err != nil || string(rest) != tail {
		t.Fatal("stream tail changed", err)
	}
	check(2)
}

// Delay the Transport's final EOF probe until response bytes have crossed
// both HTTP/1.1 hops. No errors are injected into either body.
type delayedEOF struct {
	io.ReadCloser
	left   int64
	probe  <-chan struct{}
	result chan<- error
}

func (b *delayedEOF) Read(buf []byte) (int, error) {
	if b.left > 0 {
		n, err := b.ReadCloser.Read(buf)
		b.left -= int64(n)
		return n, err
	}
	select {
	case <-b.probe:
	case <-time.After(2 * time.Second):
		return 0, fmt.Errorf("waiting for first response bytes")
	}
	n, err := b.ReadCloser.Read(buf)
	b.result <- err
	return n, err
}

func TestProxyConcurrentChunkedSSEAndJSON(t *testing.T) {
	const streams = 4
	const split = 36623 // Linux CI stopped inside the SSE comment here.
	const call = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_catalog"}}`
	const jsonBody = `{"customers":[{"email":"reader@example.com"}]}`
	const tail = "data: [DONE]\n\n"
	prefix := "event: message\ndata: " + `{"jsonrpc":"2.0","id":1,"result":{"customers":[{"email":"reader@example.com"}]}}` + "\n\n:" + strings.Repeat(" ", 64<<10) + "\n\n"
	resume, release := make(chan struct{}), make(chan struct{})
	c, proxy, front := fixture(t, enforce.ModeEnforce, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/mcp" {
			w.Header().Set("Content-Type", "application/json")
			if _, err := io.WriteString(w, jsonBody); err != nil {
				t.Error(err)
			}
			return
		}
		if body, err := io.ReadAll(r.Body); err != nil || string(body) != call {
			t.Error("request body changed", err)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		for i, part := range []string{prefix[:split], prefix[split:], tail} {
			if _, err := io.WriteString(w, part); err != nil {
				t.Error(err)
				return
			}
			if err := http.NewResponseController(w).Flush(); err != nil {
				t.Error(err)
				return
			}
			if i == 2 {
				return
			}
			barrier := resume
			if i == 1 {
				barrier = release
			}
			select {
			case <-r.Context().Done():
				return
			case <-barrier:
			}
		}
	})
	probe := make(chan struct{})
	results := make(chan error, streams)
	proxy.proxy.Transport = budgetTransport(func(r *http.Request) (*http.Response, error) {
		if r.Method == "POST" {
			r.Body = &delayedEOF{ReadCloser: r.Body, left: r.ContentLength, probe: probe, result: results}
		}
		return proxy.transport.RoundTrip(r)
	})
	client := front.Client()
	var wg sync.WaitGroup
	partial, full := make(chan struct{}, streams), make(chan struct{}, streams)
	for i := range streams {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req, err := http.NewRequestWithContext(t.Context(), "POST", front.URL+"/mcp", strings.NewReader(call))
			if err != nil {
				t.Error(err)
				return
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Accept", "application/json, text/event-stream")
			req.Header.Set("Mcp-Protocol-Version", "2025-03-26")
			req.Header.Set("Cookie", fmt.Sprintf("sid=stream-%d", i))
			resp, err := client.Do(req)
			if err != nil {
				t.Error(err)
				return
			}
			defer resp.Body.Close()
			if resp.StatusCode != 200 || len(resp.TransferEncoding) != 1 || resp.TransferEncoding[0] != "chunked" {
				t.Error(resp.Status, resp.TransferEncoding)
				return
			}
			for j, want := range []string{prefix[:split], prefix[split:]} {
				buf := make([]byte, len(want))
				if n, err := io.ReadFull(resp.Body, buf); err != nil || string(buf) != want {
					t.Errorf("stream %d: SSE prefix: read %d of %d bytes: %v", i, j*split+n, len(prefix), err)
					return
				}
				if j == 0 {
					partial <- struct{}{}
				} else {
					full <- struct{}{}
				}
			}
			if got, err := io.ReadAll(resp.Body); err != nil || string(got) != tail {
				t.Error("tail changed", err)
			}
		}()
	}
	defer wg.Wait()
	finish := sync.OnceFunc(func() { close(release) })
	proceed := sync.OnceFunc(func() { close(resume) })
	defer finish()
	defer proceed()
	for range streams {
		select {
		case <-partial:
		case <-time.After(2 * time.Second):
			t.Fatal("prefix stalled")
		}
	}
	if status, _, body := get(t, front, "/api/items", "reader", ""); status != 200 || body != jsonBody {
		t.Fatal("JSON during prefix", status)
	}
	close(probe)
	for range streams {
		select {
		case err := <-results:
			if err != io.EOF {
				t.Errorf("request EOF probe: %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("missing EOF probe")
		}
	}
	if t.Failed() {
		wg.Wait()
		return
	}
	proceed()
	for range streams {
		select {
		case <-full:
		case <-time.After(2 * time.Second):
			t.Fatal("prefix truncated")
		}
	}
	if status, _, body := get(t, front, "/api/items", "reader", ""); status != 200 || body != jsonBody {
		t.Fatal("JSON before tail", status)
	}
	if n := c.MetricsSnapshot().D10Responses; n != 2 {
		t.Fatal("premature SSE observation", n)
	}
	finish()
	wg.Wait()
	if m := c.MetricsSnapshot(); m.D10Responses != streams+2 || m.D10RecordsInspected != streams+2 {
		t.Fatal(m)
	}
}
