// Package livedemo exercises the complete HTTP shield against private,
// short-lived loopback fixtures. Requests always target its own listeners.
package livedemo

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing/fstest"
	"time"

	"github.com/0xauditx/trailglass/internal/console"
	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/live"
	"github.com/0xauditx/trailglass/internal/remediate"
	"github.com/0xauditx/trailglass/internal/rules"
	"github.com/0xauditx/trailglass/internal/shield"
	"github.com/0xauditx/trailglass/internal/store"
	embedded "github.com/0xauditx/trailglass/rules"
)

const (
	tenant        = "demo"
	local         = "127.0.0.1:0"
	health        = "/api/v1/health"
	products      = "/api/v1/products"
	profile       = "/api/v1/profile"
	users         = "/api/v1/users/"
	sessionHeader = "X-Demo-Session"
)

type demo struct {
	coord                             *live.Coordinator
	actions                           *remediate.Dispatcher
	blockfile                         string
	proxyURL                          string
	client                            *http.Client
	hits, expected, alerts, disrupted atomic.Uint64
	runSeq                            atomic.Uint64
	waiting, release                  chan struct{}
	cacheTag                          atomic.Value
}

// Run completes one checked burst, without starting the console.
func Run(ctx context.Context) error { return run(ctx, "", os.Stdout) }

// Serve continues with low-volume traffic for operator interaction.
func Serve(ctx context.Context, addr string) error {
	if addr == "" {
		addr = console.DefaultAddr
	}
	return run(ctx, addr, os.Stdout)
}

func run(ctx context.Context, addr string, out io.Writer) (err error) {
	d := &demo{waiting: make(chan struct{}), release: make(chan struct{})}
	dir, err := os.MkdirTemp("", "trailglass-live-")
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, os.RemoveAll(dir)) }()
	d.blockfile = filepath.Join(dir, "deny.map")
	webhook, err := start(server(d.webhook))
	if err != nil {
		return err
	}
	defer webhook.close(&err)
	d.actions, err = remediate.Open(remediate.Config{
		Journal: filepath.Join(dir, "operations.jsonl"), EnableApply: true, Workers: 2,
		Blockfile: &remediate.BlockfileConfig{Path: d.blockfile, Format: "map", Tenant: tenant, Scope: enforce.Session},
		Notify:    []remediate.NotifyConfig{{Kind: "generic", URL: webhook.url}},
	})
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, d.actions.Close()) }()
	pack, err := rules.Load("")
	if err != nil {
		return err
	}
	budgets := store.NewMemory(1024)
	defer func() { err = errors.Join(err, budgets.Close()) }()
	d.coord, err = live.New(live.Options{Mode: enforce.ModeEnforce, Rules: pack, Budgets: budgets, Timeout: time.Second, SweepThreshold: 12, DenialThreshold: 12, OnAction: d.actions.OnAction})
	if err != nil {
		return err
	}
	defer d.coord.Close()
	var ui *console.LiveServer
	if addr != "" {
		ui, err = console.NewLive(addr, d.coord, console.LiveOptions{
			Tenant: tenant, Demo: true, DemoTrigger: d.trigger, KnownBenignDisrupted: d.disrupted.Load, Remediation: d.actions,
		})
		if err != nil {
			return err
		}
		defer ui.Close()
	}
	origin, err := start(server(d.backend))
	if err != nil {
		return err
	}
	defer origin.close(&err)
	p, err := shield.New(origin.url, shield.Config{
		Tenant: tenant, Difficulty: 14, Rules: pack, EnableSimulatedWrites: true,
		TrustedProxies:    []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
		CredentialHeaders: []string{"X-API-Key"},
		SessionHeader:     sessionHeader, WorkloadHeader: "X-Demo-Workload",
	}, d.coord)
	if err != nil {
		return err
	}
	defer p.Close()
	s := shield.Server(local, p)
	s.WriteTimeout = 10 * time.Second
	front, err := start(s)
	if err != nil {
		return err
	}
	defer front.close(&err)
	d.proxyURL = front.url
	d.client = &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		DialContext: (&net.Dialer{Timeout: 2 * time.Second}).DialContext, MaxConnsPerHost: 12, MaxIdleConnsPerHost: 8, IdleConnTimeout: 10 * time.Second,
	}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer d.client.CloseIdleConnections()
	if err := d.burst(ctx, out); err != nil {
		return err
	}
	if addr == "" {
		return nil
	}

	// Keep the checked identity-block burst intact. Publish the API policy
	// before accepting interactive traffic or starting the background loop.
	api, err := apiRules()
	if err != nil {
		return err
	}
	if !p.SetRules(api) || !d.coord.SetRules(api) {
		return errors.New("could not activate demo API rules")
	}
	room, err := start(ui.HTTP)
	if err != nil {
		return err
	}
	defer room.close(&err)
	if _, err = fmt.Fprintln(out, "Live War-Room", room.url+"/ · Ctrl-C to stop"); err != nil {
		return err
	}
	err = d.traffic(ctx, room.done)
	if errors.Is(err, context.Canceled) && ctx.Err() == context.Canceled {
		return nil
	}
	return err
}

func apiRules() (*rules.Snapshot, error) {
	packs := fstest.MapFS{}
	for _, name := range []string{"behaviors.json", "decoys.json", "fingerprints.json"} {
		data, err := embedded.Builtin.ReadFile(name)
		if err != nil {
			return nil, err
		}
		packs[name] = &fstest.MapFile{Data: data}
	}
	// Preserve duration strings and the rest of the embedded rule pack.
	var doc map[string]any
	if err := json.Unmarshal(packs["behaviors.json"].Data, &doc); err != nil {
		return nil, err
	}
	budget, ok := doc["d10_exfil_budget"].(map[string]any)
	if !ok {
		return nil, errors.New("missing demo export budget")
	}
	budget["block_scope"], budget["api_warning"] = "route", "observe"
	data, err := json.Marshal(doc)
	if err != nil {
		return nil, err
	}
	packs["behaviors.json"].Data = data
	return rules.Compile(packs)
}

func server(handler http.HandlerFunc) *http.Server {
	return &http.Server{Addr: local, Handler: handler, ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 10 * time.Second, MaxHeaderBytes: 16384}
}

type listener struct {
	url    string
	server *http.Server
	done   chan error
}

func start(s *http.Server) (*listener, error) {
	ln, err := net.Listen("tcp", s.Addr)
	if err != nil {
		return nil, err
	}
	l := &listener{"http://" + ln.Addr().String(), s, make(chan error, 1)}
	go func() {
		defer close(l.done)
		if err := s.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
			l.done <- err
		}
	}()
	return l, nil
}

func (l *listener) close(result *error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := l.server.Shutdown(ctx); err != nil {
		*result = errors.Join(*result, err, l.server.Close())
	}
	*result = errors.Join(*result, <-l.done)
}

// Count before routing, including unexpected requests. The origin header
// also lets concurrent scenarios assert each individual isolation decision.
func (d *demo) backend(w http.ResponseWriter, r *http.Request) {
	d.hits.Add(1)
	w.Header().Set("X-Demo-Origin", "1")
	w.Header().Set("Content-Type", "application/json")
	switch path := r.URL.Path; {
	case path == "/api/v1/customers" || path == "/api/customers" || path == "/api/orders":
		q := r.URL.Query()
		page, ep := strconv.Atoi(q.Get("page"))
		limit, el := strconv.Atoi(q.Get("limit"))
		if ep != nil || el != nil || page < 1 || page > 20 || (limit != 10 && limit != 50) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if path == "/api/orders" {
			orders := make([]struct {
				ID int `json:"id"`
			}, limit)
			for i := range orders {
				orders[i].ID = (page-1)*limit + i + 1
			}
			if err := json.NewEncoder(w).Encode(map[string]any{"page": page, "orders": orders}); err != nil {
				panic(http.ErrAbortHandler)
			}
			return
		}
		rows := make([]customer, limit)
		for i := range rows {
			id := (page-1)*limit + i + 1
			rows[i] = customer{ID: id, Email: fmt.Sprintf("demo%d@example.test", id), Phone: fmt.Sprintf("+1-202-555-01%02d", id%100), Balance: id * 10}
		}
		w.Header().Set("Content-Encoding", "gzip")
		gz := gzip.NewWriter(w)
		if err := errors.Join(json.NewEncoder(gz).Encode(map[string]any{"page": page, "customers": rows}), gz.Close()); err != nil {
			panic(http.ErrAbortHandler)
		}
		return
	case path == "/mcp" && r.Method == http.MethodPost:
		io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"content":[]}}`)
		return
	case path == "/graphql":
		var request struct{ Query string }
		if r.Method != "POST" || json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&request) != nil || request.Query == "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		io.WriteString(w, `{"data":{"dashboard":{"orders":[{"id":1}]}}}`)
		return
	case strings.HasPrefix(path, "/api/v1/probe-"):
		w.WriteHeader(http.StatusNotFound)
	case path == health:
	case path == profile:
		io.WriteString(w, `{"data":[{"role":"analyst"}]}`)
		return
	case path == products:
		if r.URL.RawQuery == "cached" {
			if tag, ok := d.cacheTag.Load().(string); ok {
				w.Header().Set("X-Demo-Cache-Tag", tag)
			}
		}
		io.WriteString(w, `{"items":[{"id":1},{"id":2}]}`)
		return
	case strings.HasPrefix(path, users):
		session := r.Header.Get(sessionHeader)
		if session != "Browser" && session != "Browser_Preview" {
			if path == users+"12" && session == "Sweep" {
				select {
				case d.waiting <- struct{}{}:
				case <-d.release:
				case <-r.Context().Done():
					return
				}
				select {
				case <-d.release:
				case <-r.Context().Done():
					return
				}
			}
			w.WriteHeader(http.StatusForbidden)
		}
	default:
		w.WriteHeader(http.StatusNotFound)
	}
	io.WriteString(w, `{"service":"local-demo"}`)
}

func (d *demo) webhook(w http.ResponseWriter, r *http.Request) {
	var msg struct{ Action, Detector, Scope, Reference string }
	if r.Method != "POST" || json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&msg) != nil || msg.Action != "block" || msg.Scope == "" || msg.Reference == "" || msg.Detector == "" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	d.alerts.Add(1)
	w.WriteHeader(http.StatusNoContent)
}
