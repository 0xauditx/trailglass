// Command load-test measures the local HTTP path through the production Shield.
package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/0xauditx/trailglass/internal/config"
	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/live"
	"github.com/0xauditx/trailglass/internal/remediate"
	"github.com/0xauditx/trailglass/internal/shield"
	"github.com/0xauditx/trailglass/internal/store"
)

const (
	customers      = 32
	requestTimeout = 5 * time.Second
	mib            = 1 << 20
)

type options struct {
	duration             time.Duration
	enforceRecovery      bool
	budgetWindow         time.Duration
	admissionTimeout     time.Duration
	concurrency, streams int
	storeURL, stateDir   string
}

type scenario struct {
	name     string
	mode     enforce.Mode
	encoding string
	streams  int
}

type result struct {
	Name     string  `json:"scenario"`
	Requests uint64  `json:"requests"`
	Seconds  float64 `json:"seconds"`
	RPS      float64 `json:"rps"`
	P50      float64 `json:"p50_ms"`
	P95      float64 `json:"p95_ms"`
	P99      float64 `json:"p99_ms"`
	Delta    float64 `json:"p50_delta_ms"`
	Heap     float64 `json:"peak_heap_mib"`
	Sys      float64 `json:"peak_sys_mib"`
	Skips    uint64  `json:"global_budget_exceeded"`
	Records  uint64  `json:"records_inspected"`
}

type report struct {
	GoVersion, OS, Arch, Store                                          string
	CPUs, GOMAXPROCS, Concurrency, SSEConnections, JSONBytes, GzipBytes int
	Duration                                                            string
	Results                                                             []result
	Recovery                                                            *recoveryReport `json:",omitempty"`
}

func payloads() (map[string][]byte, error) {
	var buf bytes.Buffer
	buf.WriteString(`{"customers":[`)
	for i := range customers {
		if i > 0 {
			buf.WriteByte(',')
		}
		fmt.Fprintf(&buf, `{"id":"cus_%06d","name":"Customer %02d","email":"reader%02d@example.com","plan":"standard","region":"west","active":true,"created":"2025-04-01T10:00:00Z"}`, i, i, i)
	}
	buf.WriteString(`],"next_cursor":"page_02"}`)
	var compressed bytes.Buffer
	z := gzip.NewWriter(&compressed)
	_, err := z.Write(buf.Bytes())
	if err = errors.Join(err, z.Close()); err != nil {
		return nil, err
	}
	return map[string][]byte{"identity": buf.Bytes(), "gzip": compressed.Bytes()}, nil
}

// A full inspection prefix must release its reservation while the stream
// remains open. The final event proves the stream survived the entire run.
var prefix = "event: message\ndata: " + `{"jsonrpc":"2.0","id":1,"result":{"customers":[{"email":"reader@example.com"}]}}` + "\n\n:" + strings.Repeat(" ", 64<<10) + "\n\n"

const tail = "data: " + `{"jsonrpc":"2.0","method":"notifications/tools/list_changed"}` + "\n\n"

func origin(payload map[string][]byte, release <-chan struct{}) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/customers", func(w http.ResponseWriter, r *http.Request) {
		enc := r.Header.Get("Accept-Encoding")
		w.Header().Set("Content-Type", "application/json")
		if enc == "gzip" {
			w.Header().Set("Content-Encoding", "gzip")
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(payload[enc])))
		w.Write(payload[enc])
	})
	mux.HandleFunc("POST /mcp", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "text/event-stream")
		if _, err := io.WriteString(w, prefix); err != nil {
			return
		}
		w.(http.Flusher).Flush()
		select {
		case <-r.Context().Done():
		case <-release:
			_, _ = io.WriteString(w, tail)
			w.(http.Flusher).Flush()
		}
	})
	return mux
}

func server(h http.Handler, d time.Duration) *httptest.Server {
	s := httptest.NewUnstartedServer(h)
	s.Config.ReadHeaderTimeout = requestTimeout
	s.Config.IdleTimeout = 30 * time.Second
	s.Config.WriteTimeout = d + 3*requestTimeout
	s.Start()
	return s
}

func openStream(ctx context.Context, client *http.Client, base string, i int) (io.ReadCloser, error) {
	const call = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_catalog"}}`
	req, err := http.NewRequestWithContext(ctx, "POST", base+"/mcp", strings.NewReader(call))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Mcp-Protocol-Version", "2025-03-26")
	req.Header.Set("Cookie", "sid=stream-"+strconv.Itoa(i))
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "text/event-stream" {
		return nil, errors.Join(fmt.Errorf("unexpected SSE response: %s (%s)", resp.Status, resp.Header.Get("Content-Type")), resp.Body.Close())
	}
	buf := make([]byte, len(prefix))
	if n, err := io.ReadFull(resp.Body, buf); err != nil {
		return nil, errors.Join(fmt.Errorf("SSE prefix: read %d of %d bytes: %w", n, len(buf), err), resp.Body.Close())
	}
	if string(buf) != prefix {
		return nil, errors.Join(errors.New("SSE prefix changed"), resp.Body.Close())
	}
	return resp.Body, nil
}

func request(ctx context.Context, client *http.Client, url, enc, sid string, buf, want []byte) error {
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept-Encoding", enc)
	req.Header.Set("Cookie", "sid="+sid)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return errors.Join(fmt.Errorf("unexpected %s response: %s", enc, resp.Status), resp.Body.Close())
	}
	// The origin declares the wire length for both encodings.
	n, err := io.ReadFull(resp.Body, buf)
	if err = errors.Join(err, resp.Body.Close()); err != nil {
		return fmt.Errorf("%s response %s: read %d of %d bytes: %w", enc, resp.Status, n, len(buf), err)
	}
	if resp.ContentLength != int64(n) || !bytes.Equal(buf[:n], want) || (enc == "gzip") != (resp.Header.Get("Content-Encoding") == "gzip") {
		return fmt.Errorf("unexpected %s response: %s, %d bytes", enc, resp.Status, n)
	}
	return nil
}

// Fixed space per worker, with 1% logarithmic bins in nanoseconds.
type histogram [2400]uint64

func (h *histogram) add(d time.Duration) {
	i := int(math.Log(float64(max(d, 1))) / math.Log(1.01))
	h[min(i, len(h)-1)]++
}

func (h *histogram) percentile(rank uint64) float64 {
	for i, n := range h {
		if n >= rank {
			return math.Pow(1.01, float64(i+1)) / 1e6
		}
		rank -= n
	}
	return 0
}

func (r *result) sample() {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	r.Heap = max(r.Heap, float64(m.HeapAlloc)/mib)
	r.Sys = max(r.Sys, float64(m.Sys)/mib)
}

func traffic(o options, client *http.Client, base, encoding string, want []byte, r *result) error {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var wg sync.WaitGroup
	hist := make([]histogram, o.concurrency)
	fail := make(chan error, 1)
	r.sample()
	start := time.Now()
	end := start.Add(o.duration)
	for worker := range hist {
		wg.Add(1)
		go func() {
			defer wg.Done()
			buf := make([]byte, len(want))
			for n := 0; ctx.Err() == nil && time.Now().Before(end); n++ {
				// Seven pages stay below the built-in D10 challenge threshold.
				sid := strconv.Itoa(worker) + "-" + strconv.Itoa(n/7)
				t := time.Now()
				if err := request(ctx, client, base+"/api/customers", encoding, sid, buf, want); err != nil {
					select {
					case fail <- err:
					default:
					}
					cancel()
					return
				}
				hist[worker].add(time.Since(t))
			}
		}()
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			r.sample()
		case <-done:
			r.Seconds = time.Since(start).Seconds()
			r.sample()
			select {
			case err := <-fail:
				return err
			default:
			}
			var total histogram
			for i := range hist {
				for j, count := range hist[i] {
					total[j] += count
					r.Requests += count
				}
			}
			if r.Requests == 0 {
				return errors.New("no completed requests")
			}
			r.RPS = float64(r.Requests) / r.Seconds
			r.P50 = total.percentile((r.Requests*50 + 99) / 100)
			r.P95 = total.percentile((r.Requests*95 + 99) / 100)
			r.P99 = total.percentile((r.Requests*99 + 99) / 100)
			return nil
		}
	}
}

type backend interface {
	store.BudgetStore
	store.RestrictionStore
	store.NonceStore
}

func runCase(o options, s scenario, payload map[string][]byte, recovery *recoveryReport) (r result, err error) {
	r.Name = s.name
	var dir string
	if o.stateDir != "" {
		dir, err = os.MkdirTemp(o.stateDir, "trailglass-load-")
		if err != nil {
			return r, err
		}
		defer func() { err = errors.Join(err, os.RemoveAll(dir)) }()
	}
	release := make(chan struct{})
	handler := origin(payload, release)
	if recovery != nil {
		handler = recovery.origin(payload["identity"])
	}
	up := server(handler, o.duration)
	defer up.Close()
	base := up.URL
	var coord *live.Coordinator
	var proxy *httptest.Server
	if s.mode != "" {
		ctx, cancel := context.WithTimeout(context.Background(), requestTimeout)
		defer cancel()
		var db backend
		cfg := shield.Config{Tenant: "load", SessionCookie: "sid"}
		opts := live.Options{Mode: s.mode, Timeout: time.Second}
		if recovery != nil {
			opts.Rules, err = recoveryRules(o.budgetWindow)
			if err != nil {
				return r, err
			}
			cfg.Rules = opts.Rules
			cfg.SessionCookie = ""
			cfg.CredentialHeaders = []string{"X-API-Key"}
		}
		switch {
		case dir != "":
			keys, e := store.LoadOrCreateKeys(filepath.Join(dir, "keys.json"))
			if e != nil {
				return r, e
			}
			cfg.Keys = &keys
			cfg.IPResolver = remediate.NewIPResolver(65536)
			opts.Timeout = o.admissionTimeout // Zero uses the coordinator's 25ms default.
			opts.FailOpen = config.DefaultRuntime().FailOpen
			opts.StoreBackend = "file"
			db, err = store.OpenFile(dir, 65536)
			if err != nil {
				return r, err
			}
		case o.storeURL != "":
			opts.StoreBackend = "redis"
			db, err = store.OpenRedisWithOptions(ctx, o.storeURL, store.RedisOptions{PoolSize: min(o.concurrency, 128)})
			if err != nil {
				return r, errors.New("cannot open Redis test store")
			}
		default:
			db = store.NewMemory(0)
		}
		defer func() { err = errors.Join(err, db.Close()) }()
		var blocks *store.SyncedBlocks
		blocks, err = store.NewSyncedBlocks(ctx, db, 0)
		if err != nil {
			return r, err
		}
		defer func() { err = errors.Join(err, blocks.Close()) }()
		opts.Budgets = db
		opts.SyncedBlocks = blocks
		coord, err = live.New(opts)
		if err != nil {
			return r, err
		}
		defer coord.Close()
		if dir != "" {
			coord.EnableBudgetView()
		}
		cfg.Nonces = db
		p, err := shield.New(base, cfg, coord)
		if err != nil {
			return r, err
		}
		defer p.Close()
		proxy = server(p, o.duration)
		defer proxy.Close()
		base = proxy.URL
	}
	tr := &http.Transport{DisableCompression: true, MaxIdleConnsPerHost: o.concurrency, ResponseHeaderTimeout: requestTimeout, IdleConnTimeout: 30 * time.Second}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: requestTimeout}
	if recovery != nil {
		if err = recovery.traffic(o, client, base, payload["identity"]); err != nil {
			return r, err
		}
		proxy.Close()
		return r, recovery.verify(coord.Snapshot())
	}
	streamClient := &http.Client{Transport: tr, Timeout: o.duration + 2*requestTimeout}
	ctx, cancel := context.WithTimeout(context.Background(), o.duration+2*requestTimeout)
	defer cancel()
	var before runtime.MemStats
	if s.streams > 0 {
		runtime.GC()
		runtime.ReadMemStats(&before)
	}
	var streams []io.ReadCloser
	for i := range s.streams {
		body, e := openStream(ctx, streamClient, base, i)
		if e != nil {
			return r, fmt.Errorf("open SSE stream %d: %w", i, e)
		}
		defer func() { err = errors.Join(err, body.Close()) }()
		streams = append(streams, body)
	}
	runtime.GC()
	if s.streams > 0 {
		var opened runtime.MemStats
		runtime.ReadMemStats(&opened)
		// Include both HTTP hops, the clients and initial policy state.
		if opened.HeapAlloc > before.HeapAlloc+uint64(16+s.streams)*mib {
			return r, errors.New("open SSE streams exceeded the retained heap allowance")
		}
	}
	if err = traffic(o, client, base, s.encoding, payload[s.encoding], &r); err != nil {
		return r, err
	}
	close(release)
	for _, body := range streams {
		data, e := io.ReadAll(io.LimitReader(body, int64(len(tail)+1)))
		if e != nil || string(data) != tail {
			return r, errors.Join(errors.New("SSE stream ended incorrectly"), e)
		}
	}
	if coord != nil {
		// Wait for all server callbacks, including observations after the last write.
		proxy.Close()
		snap := coord.Snapshot()
		r.Skips = snap.D10ResponsesSkipped["global_budget_exceeded"]
		r.Records = snap.Counters["d10_records_inspected"]
		storeErrors := snap.Counters["store_errors"]
		syncError := snap.Counters["store_sync_error"]
		settlementErrors := snap.Counters["d10_settlement_errors"]
		drops := snap.Counters["observation_drops"]
		if snap.Degraded != 0 || storeErrors != 0 || syncError != 0 || settlementErrors != 0 || drops != 0 {
			return r, fmt.Errorf("RPS=%.0f p99=%.3fms degraded=%d store_errors=%d sync_error=%d settlement_errors=%d observation_drops=%d",
				r.RPS, r.P99, snap.Degraded, storeErrors, syncError, settlementErrors, drops)
		}
		if r.Skips != 0 || snap.Counters["d10_responses"] != r.Requests+uint64(s.streams) || r.Records != r.Requests*customers+uint64(s.streams) {
			return r, fmt.Errorf("D10 mismatch: %d requests, %d streams, %d responses, %d records, %d global_budget_exceeded", r.Requests, s.streams, snap.Counters["d10_responses"], r.Records, r.Skips)
		}
	}
	return r, nil
}

func run(o options) (report, error) {
	if o.stateDir != "" && o.storeURL != "" {
		return report{}, errors.New("--state-dir and --store-url are mutually exclusive")
	}
	if o.enforceRecovery {
		o.streams = 0
		if o.concurrency < 3 || o.budgetWindow < time.Second || o.budgetWindow > 24*time.Hour || o.duration <= 3*o.budgetWindow {
			return report{}, errors.New("recovery requires at least 3 clients, a budget window of at least 1s and duration longer than 3 windows")
		}
	}
	if o.duration <= 0 || o.duration > 24*time.Hour || o.concurrency < 1 || o.concurrency > 512 || o.streams < 0 || o.streams > 512-o.concurrency {
		return report{}, errors.New("duration must be positive and at most 24h; require concurrency >= 1, sse-conns >= 0 and at most 512 combined connections")
	}
	body, err := payloads()
	if err != nil {
		return report{}, err
	}
	out := report{GoVersion: runtime.Version(), OS: runtime.GOOS, Arch: runtime.GOARCH, CPUs: runtime.NumCPU(), GOMAXPROCS: runtime.GOMAXPROCS(0), Store: "memory", Concurrency: o.concurrency, SSEConnections: o.streams, Duration: o.duration.String(), JSONBytes: len(body["identity"]), GzipBytes: len(body["gzip"])}
	if o.stateDir != "" {
		out.Store = "file"
	} else if o.storeURL != "" {
		out.Store = "Redis/Valkey"
	}
	if o.enforceRecovery {
		out.Recovery = newRecoveryReport(o.budgetWindow)
		_, err := runCase(o, scenario{mode: enforce.ModeEnforce}, body, out.Recovery)
		return out, err
	}
	for _, s := range []scenario{
		{"Direct Origin (5 KB JSON)", "", "identity", 0},
		{"Shield Shadow (5 KB JSON, D10 inspect)", enforce.ModeShadow, "identity", 0},
		{"Shield Enforce (5 KB JSON, D10 inspect)", enforce.ModeEnforce, "identity", 0},
		{"Shield Enforce (5 KB gzip JSON, D10 inspect)", enforce.ModeEnforce, "gzip", 0},
		{fmt.Sprintf("Shield Enforce (%d open SSE streams + JSON)", o.streams), enforce.ModeEnforce, "identity", o.streams},
	} {
		r, err := runCase(o, s, body, nil)
		if err != nil {
			return out, fmt.Errorf("%s: %w", s.name, err)
		}
		if len(out.Results) > 0 {
			r.Delta = r.P50 - out.Results[0].P50
		}
		out.Results = append(out.Results, r)
	}
	return out, nil
}

func main() {
	var o options
	flag.DurationVar(&o.duration, "duration", 3*time.Second, "duration per case")
	flag.BoolVar(&o.enforceRecovery, "enforce-recovery", false, "verify sustained route limits, isolation and recovery (default duration 3.5 windows)")
	flag.DurationVar(&o.budgetWindow, "budget-window", time.Second, "enforcement recovery window (minimum 1s)")
	flag.IntVar(&o.concurrency, "concurrency", 32, "concurrent JSON clients")
	flag.IntVar(&o.streams, "sse-conns", 64, "open MCP streams during the final case")
	flag.StringVar(&o.storeURL, "store-url", "", "isolated redis:// or rediss:// store (default in-memory)")
	flag.StringVar(&o.stateDir, "state-dir", "", "parent directory for temporary file stores (exclusive with --store-url)")
	path := flag.String("json-out", "", "optional report path")
	flag.Parse()
	if o.enforceRecovery {
		explicitDuration := false
		flag.Visit(func(f *flag.Flag) { explicitDuration = explicitDuration || f.Name == "duration" })
		if !explicitDuration {
			o.duration = 3*o.budgetWindow + o.budgetWindow/2
		}
	}
	out, err := run(o)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if out.Recovery != nil {
		out.printRecovery()
	} else {
		fmt.Printf("%s/%s · %d logical CPUs · %s · GOMAXPROCS=%d · %s · %s/case · %d clients · JSON %d B / gzip %d B\n\n", out.OS, out.Arch, out.CPUs, out.GoVersion, out.GOMAXPROCS, out.Store, out.Duration, out.Concurrency, out.JSONBytes, out.GzipBytes)
		fmt.Println("| Scenario | RPS | p50 ms | p95 ms | p99 ms | Δ p50 ms | Heap MiB | Sys MiB | Budget skips |")
		fmt.Println("|:--|--:|--:|--:|--:|--:|--:|--:|--:|")
		for _, r := range out.Results {
			fmt.Printf("| %s | %.0f | %.3f | %.3f | %.3f | %+.3f | %.1f | %.1f | %d |\n", r.Name, r.RPS, r.P50, r.P95, r.P99, r.Delta, r.Heap, r.Sys, r.Skips)
		}
	}
	if *path != "" {
		data, err := json.MarshalIndent(out, "", "  ")
		if err == nil {
			err = os.WriteFile(*path, append(data, '\n'), 0600)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
}
