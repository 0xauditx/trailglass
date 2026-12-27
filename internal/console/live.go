package console

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/event"
	"github.com/0xauditx/trailglass/internal/live"
	"github.com/0xauditx/trailglass/internal/observability"
	"github.com/0xauditx/trailglass/internal/remediate"
)

//go:embed live.html
var livePage string

const demoRunTimeout = 10 * time.Second

// DemoRunResult accounts for a single simulation, including any proof exchange.
type DemoRunResult struct {
	Scenario         string `json:"scenario"`
	Label            string `json:"label"`
	Mode             string `json:"mode"`
	RequestsSent     int    `json:"requests_sent"`
	OriginHits       int    `json:"origin_hits"`
	Challenged       int    `json:"challenged"`
	Blocked          int    `json:"blocked"`
	DecoyIsolated    int    `json:"decoy_isolated"`
	RecordsDelivered int    `json:"records_delivered"`
	RecordsAttempted int    `json:"records_attempted"`
	PoWSolved        bool   `json:"pow_solved"`
	Outcome          string `json:"outcome"`
	Summary          string `json:"summary"`
}

type LiveOptions struct {
	Ready                func() bool
	Tenant               string
	Token                []byte
	Demo                 bool
	DemoTrigger          func(ctx context.Context, scenario string) (DemoRunResult, error)
	KnownBenignDisrupted func() uint64
	Remediation          interface {
		CancelAndRevoke(string, enforce.Scope, string)
		Receipts() []remediate.Receipt
	}
}

type LiveServer struct {
	HTTP        *http.Server
	coord       *live.Coordinator
	opts        LiveOptions
	digest      [32]byte
	hub         hub
	stop        chan struct{}
	once        sync.Once
	triggerBusy atomic.Bool
	mu          sync.Mutex
	revision    uint64
	audit       []operatorRecord
}

type storeView struct {
	Commands       uint64 `json:"commands"`
	TotalLatencyNS uint64 `json:"total_latency_ns"`
	CircuitOpen    bool   `json:"circuit_open"`
	CircuitTrips   uint64 `json:"circuit_trips"`
}

type liveView struct {
	live.LiveSnapshot
	StoreStats           *storeView          `json:"store_stats,omitempty"`
	Tenant               string              `json:"tenant_ref"`
	Revision             uint64              `json:"revision"`
	Audit                []operatorRecord    `json:"operator_audit"`
	Receipts             []remediate.Receipt `json:"remediation_receipts"`
	Demo                 bool                `json:"demo"`
	KnownBenignDisrupted *uint64             `json:"known_benign_disrupted,omitempty"`
}

func writeReadiness(w http.ResponseWriter, ready func() bool) {
	if ready != nil && !ready() {
		http.Error(w, "draining", http.StatusServiceUnavailable)
		return
	}
	fmt.Fprintln(w, "ok")
}

// MetricsServer exposes only aggregate counters and health, including on
// non-loopback interfaces. It has no operator routes or console event stream.
func MetricsServer(addr string, c *live.Coordinator, remediationDrops func() uint64, readiness ...func() bool) (*http.Server, error) {
	if _, port, err := net.SplitHostPort(addr); err != nil || port == "" || c == nil {
		return nil, errors.New("metrics require a listener address and coordinator")
	}
	var ready func() bool
	if len(readiness) > 0 {
		ready = readiness[0]
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/metrics" && r.URL.Path != "/healthz" && r.URL.Path != "/readyz" {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		if r.URL.Path == "/readyz" {
			writeReadiness(w, ready)
			return
		}
		if r.URL.Path == "/healthz" {
			fmt.Fprintln(w, "ok")
			return
		}
		var drops uint64
		if remediationDrops != nil {
			drops = remediationDrops()
		}
		writeMetrics(w, c.MetricsSnapshot(), drops)
	})
	return &http.Server{
		Addr: addr, Handler: handler, DisableGeneralOptionsHandler: true,
		ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second,
		WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16384,
	}, nil
}

func NewLive(addr string, c *live.Coordinator, opts LiveOptions) (*LiveServer, error) {
	if addr == "" {
		addr = DefaultAddr
	}
	bind, err := netip.ParseAddrPort(addr)
	if err != nil || !bind.Addr().IsLoopback() || c == nil || !event.ValidRef(opts.Tenant) {
		return nil, errors.New("live console requires a loopback IP, coordinator and tenant")
	}
	token := string(opts.Token)
	opts.Token = nil
	if token == "" {
		var secret [32]byte
		rand.Read(secret[:])
		token = base64.RawURLEncoding.EncodeToString(secret[:])
		if !opts.Demo {
			if _, err := fmt.Fprintln(os.Stderr, "Trailglass operator token:", token); err != nil {
				return nil, err
			}
		}
	} else if len(token) < 16 || len(token) > 4096 || strings.IndexFunc(token, func(r rune) bool { return r < 33 || r > 126 }) >= 0 {
		return nil, errors.New("operator token must contain 16 to 4096 printable non-space ASCII characters")
	}
	c.EnableBudgetView()
	s := &LiveServer{coord: c, opts: opts, digest: sha256.Sum256([]byte(token)), revision: 1, stop: make(chan struct{}),
		hub: hub{clients: map[chan struct{}]bool{}, metrics: new(observability.Metrics)}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		nonce := rand.Text()
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'nonce-"+nonce+"'; style-src 'nonce-"+nonce+"'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, strings.ReplaceAll(livePage, "__NONCE__", nonce))
	})
	if opts.Demo {
		if opts.DemoTrigger != nil {
			mux.HandleFunc("POST /api/demo/trigger", s.trigger)
		}
		mux.HandleFunc("GET /api/demo/session", func(w http.ResponseWriter, r *http.Request) {
			if !sameOrigin(r) {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]string{"token": token})
		})
	}
	mux.HandleFunc("GET /api/live/snapshot", s.snapshot)
	mux.HandleFunc("GET /api/live/budgets", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		filter := r.URL.Query().Get("filter")
		switch filter {
		case "", "all", "limited", "allowed":
			json.NewEncoder(w).Encode(s.coord.FilteredBudgets(s.opts.Tenant, filter))
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	})
	mux.HandleFunc("GET /api/live/profile", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(s.coord.Profile())
	})
	mux.HandleFunc("GET /v1/snapshot", s.snapshot)
	mux.HandleFunc("GET /api/live/events", s.hub.stream)
	mux.HandleFunc("POST /api/operator/route-allowances", s.operator)
	mux.HandleFunc("DELETE /api/operator/route-allowances", s.operator)
	mux.HandleFunc("POST /api/operator/mode", s.operator)
	mux.HandleFunc("POST /api/operator/blocks", s.operator)
	mux.HandleFunc("DELETE /api/operator/blocks", s.operator)
	mux.HandleFunc("POST /api/operator/allowlist", s.operator)
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, r *http.Request) {
		writeMetrics(w, s.coord.MetricsSnapshot(), s.remediationDrops())
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) { writeReadiness(w, opts.Ready) })
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { fmt.Fprintln(w, "ok") })
	s.HTTP = &http.Server{Addr: addr, Handler: localOnly(mux), ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16384}
	if opts.Demo && opts.DemoTrigger != nil {
		// Leave time to send a timeout response after reading the request.
		s.HTTP.WriteTimeout = s.HTTP.ReadTimeout + demoRunTimeout + time.Second
	}
	s.HTTP.RegisterOnShutdown(s.Close)
	// One shared invalidation clock. Slow subscribers never retain snapshots.
	go func() {
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			select {
			case <-s.stop:
				return
			case <-t.C:
				s.hub.notify()
			}
		}
	}()
	return s, nil
}

func (s *LiveServer) trigger(w http.ResponseWriter, r *http.Request) {
	// Match the operator guard, including duplicate-header rejection.
	if !sameOrigin(r) || len(r.Header.Values("Origin")) != 1 {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	const auth = "X-Trailglass-Operator"
	digest := sha256.Sum256([]byte(r.Header.Get(auth)))
	if len(r.Header.Values(auth)) != 1 || subtle.ConstantTimeCompare(digest[:], s.digest[:]) != 1 {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	body := http.MaxBytesReader(w, r.Body, 256)
	defer body.Close()
	// Exactly one case-sensitive key. Struct decoding accepts duplicate keys.
	dec := json.NewDecoder(body)
	start, err := dec.Token()
	if err != nil || start != json.Delim('{') {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	key, err := dec.Token()
	var scenario string
	if err != nil || key != "scenario" || dec.Decode(&scenario) != nil || dec.More() {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	end, err := dec.Token()
	if err != nil || end != json.Delim('}') || dec.Decode(new(any)) != io.EOF {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	switch scenario {
	case "exfil", "graphql", "mcp", "decoy", "path_sweep", "office":
	default:
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if !s.triggerBusy.CompareAndSwap(false, true) {
		w.WriteHeader(http.StatusConflict)
		return
	}
	defer s.triggerBusy.Store(false)
	// Another console tab may change policy mid-run. Never attribute mixed
	// results to the mode that happened to be active at the start.
	s.mu.Lock()
	revision := s.revision
	s.mu.Unlock()
	ctx, cancel := context.WithTimeout(r.Context(), demoRunTimeout)
	defer cancel()
	result, err := s.opts.DemoTrigger(ctx, scenario)
	s.hub.notify()
	if errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) {
		w.WriteHeader(http.StatusGatewayTimeout)
		return
	}
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	s.mu.Lock()
	changed := revision != s.revision
	s.mu.Unlock()
	if changed {
		w.WriteHeader(http.StatusConflict)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(result)
}

func (s *LiveServer) Close() {
	s.once.Do(func() { close(s.stop); s.hub.close() })
}

func localOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
		w.Header().Set("Referrer-Policy", "same-origin")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'")
		// Also validate Host to reject DNS rebinding to this listener.
		host, err := netip.ParseAddrPort(r.Host)
		peer, peerErr := netip.ParseAddrPort(r.RemoteAddr)
		if err != nil || peerErr != nil || !host.Addr().IsLoopback() || !peer.Addr().IsLoopback() {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *LiveServer) remediationDrops() uint64 {
	if d, ok := s.opts.Remediation.(interface{ Dropped() uint64 }); ok {
		return d.Dropped()
	}
	return 0
}

func (s *LiveServer) view() liveView {
	s.mu.Lock()
	defer s.mu.Unlock()
	v := liveView{LiveSnapshot: s.coord.Snapshot(), Tenant: s.opts.Tenant, Revision: s.revision, Audit: slices.Clone(s.audit), Demo: s.opts.Demo}
	v.ActiveRouteAllowances = s.coord.RouteAllowances(s.opts.Tenant)
	v.Counters["active_route_allowances"] = uint64(len(v.ActiveRouteAllowances))
	if stats := v.LiveSnapshot.StoreStats; stats != nil {
		v.StoreStats = &storeView{
			Commands: stats.Commands, TotalLatencyNS: stats.TotalLatencyNS,
			CircuitOpen: stats.CircuitOpen, CircuitTrips: stats.CircuitTrips,
		}
	}
	v.Counters["remediation_drops"] = s.remediationDrops()
	if s.opts.Remediation != nil {
		for _, r := range s.opts.Remediation.Receipts() {
			if r.TenantRef == s.opts.Tenant {
				r.ItemID = ""
				v.Receipts = append(v.Receipts, r)
			}
		}
	}
	if v.Demo && s.opts.KnownBenignDisrupted != nil {
		n := s.opts.KnownBenignDisrupted()
		v.KnownBenignDisrupted = &n
	}
	return v
}

func (s *LiveServer) snapshot(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(s.view())
}

func writeMetrics(w http.ResponseWriter, v live.MetricsSnapshot, remediationDrops uint64) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	counter := func(name string, n uint64) {
		fmt.Fprintf(w, "# TYPE trailglass_live_%s_total counter\ntrailglass_live_%s_total %d\n", name, name, n)
	}
	for _, m := range []struct {
		name string
		n    uint64
	}{
		{"requests", v.TotalRequests}, {"allowed", v.Allowed}, {"blocked", v.Blocked},
		{"challenged", v.Challenged}, {"pow_solved", v.PoWSolved}, {"decoy_isolated", v.DecoyIsolated},
		{"would_block", v.WouldBlock}, {"would_challenge", v.WouldChallenge},
		{"degraded", v.Degraded}, {"observation_drops", v.ObservationDrops},
		{"remediation_drops", remediationDrops},
		{"action_drops", v.ActionDrops},
		{"audit_log_drops", v.AuditLogDrops},
		{"d10_responses", v.D10Responses},
		{"d10_records_inspected", v.D10RecordsInspected},
		{"d10_exfil_blocks", v.D10ExfilBlocks},
		{"d10_api_warnings", v.D10APIWarnings},
		{"d10_budget_reached", v.D10BudgetReached},
		{"d10_route_denials", v.D10RouteDenials},
		{"d10_identity_blocks", v.D10IdentityBlocks},
		{"d10_settlement_errors", v.D10SettlementErrors},
		{"exemption_hits", v.ExemptionHits},
		{"route_allowance_hits", v.RouteAllowanceHits},
		{"marker_correlation_revocations", v.MarkerCorrelationRevocations},
	} {
		counter(m.name, m.n)
	}
	if stats := v.StoreStats; v.HasStoreStats {
		counter("store_commands", stats.Commands)
		counter("store_errors", stats.Errors)
		counter("store_circuit_trips", stats.CircuitTrips)
		open := 0
		if stats.CircuitOpen {
			open = 1
		}
		fmt.Fprintf(w, "# TYPE trailglass_live_store_circuit_open gauge\ntrailglass_live_store_circuit_open %d\n", open)
		fmt.Fprintf(w, "# TYPE trailglass_live_store_duration_seconds_sum counter\ntrailglass_live_store_duration_seconds_sum %g\n", float64(stats.TotalLatencyNS)/float64(time.Second))
	}
	fmt.Fprintln(w, "# TYPE trailglass_live_detector_hits_total counter")
	for id, count := range v.Detectors {
		fmt.Fprintf(w, "trailglass_live_detector_hits_total{detector=%q} %d\n", id, count)
	}
	fmt.Fprintln(w, "# TYPE trailglass_live_upstream_errors_total counter")
	for reason, count := range v.Upstream {
		fmt.Fprintf(w, "trailglass_live_upstream_errors_total{reason=%q} %d\n", reason, count)
	}
	fmt.Fprintln(w, "# TYPE trailglass_live_d10_responses_skipped_total counter")
	for reason, count := range v.Skips {
		fmt.Fprintf(w, "trailglass_live_d10_responses_skipped_total{reason=%q} %d\n", reason, count)
	}
	fmt.Fprintln(w, "# TYPE trailglass_live_decide_duration_seconds histogram")
	var count uint64
	for le, n := range v.Durations {
		count = n
		fmt.Fprintf(w, "trailglass_live_decide_duration_seconds_bucket{le=%q} %d\n", le, count)
	}
	fmt.Fprintf(w, "trailglass_live_decide_duration_seconds_sum %g\ntrailglass_live_decide_duration_seconds_count %d\n", v.DecideDurationSum, count)
	fmt.Fprintf(w, "# TYPE trailglass_live_active_route_allowances gauge\ntrailglass_live_active_route_allowances %d\n", v.ActiveRouteAllowances)
	fmt.Fprintf(w, "# TYPE trailglass_live_active_blocks gauge\ntrailglass_live_active_blocks %d\n", v.ActiveBlocks)
}
