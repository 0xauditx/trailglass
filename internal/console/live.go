package console

import (
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/event"
	"github.com/0xauditx/trailglass/internal/live"
	"github.com/0xauditx/trailglass/internal/observability"
	"github.com/0xauditx/trailglass/internal/remediate"
)

//go:embed live.html
var livePage string

type LiveOptions struct {
	Tenant               string
	Token                []byte
	Demo                 bool
	KnownBenignDisrupted func() uint64
	Remediation          interface {
		CancelAndRevoke(string, enforce.Scope, string)
		Receipts() []remediate.Receipt
	}
}

type LiveServer struct {
	HTTP     *http.Server
	coord    *live.Coordinator
	opts     LiveOptions
	digest   [32]byte
	hub      hub
	stop     chan struct{}
	once     sync.Once
	mu       sync.Mutex
	revision uint64
	audit    []operatorRecord
}

type liveView struct {
	live.LiveSnapshot
	Tenant               string              `json:"tenant_ref"`
	Revision             uint64              `json:"revision"`
	Audit                []operatorRecord    `json:"operator_audit"`
	Receipts             []remediate.Receipt `json:"remediation_receipts"`
	Demo                 bool                `json:"demo"`
	KnownBenignDisrupted *uint64             `json:"known_benign_disrupted,omitempty"`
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
	mux.HandleFunc("GET /api/live/profile", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(s.coord.Profile())
	})
	mux.HandleFunc("GET /v1/snapshot", s.snapshot)
	mux.HandleFunc("GET /api/live/events", s.hub.stream)
	mux.HandleFunc("POST /api/operator/mode", s.operator)
	mux.HandleFunc("POST /api/operator/blocks", s.operator)
	mux.HandleFunc("DELETE /api/operator/blocks", s.operator)
	mux.HandleFunc("POST /api/operator/allowlist", s.operator)
	mux.HandleFunc("GET /metrics", s.metrics)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { fmt.Fprintln(w, "ok") })
	s.HTTP = &http.Server{Addr: addr, Handler: localOnly(mux), ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16384}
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

func (s *LiveServer) metrics(w http.ResponseWriter, r *http.Request) {
	v := s.coord.Snapshot()
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	for _, m := range []struct {
		name string
		n    uint64
	}{
		{"requests", v.TotalRequests}, {"allowed", v.Allowed}, {"blocked", v.Blocked},
		{"challenged", v.Challenged}, {"pow_solved", v.PoWSolved}, {"decoy_isolated", v.DecoyIsolated},
		{"degraded", v.Degraded}, {"observation_drops", v.Counters["observation_drops"]},
		{"remediation_drops", s.remediationDrops()},
		{"action_drops", v.Counters["action_drops"]},
		{"audit_log_drops", v.Counters["audit_log_drops"]},
		{"d10_responses", v.Counters["d10_responses"]},
		{"d10_records_inspected", v.Counters["d10_records_inspected"]},
		{"d10_exfil_blocks", v.Counters["d10_exfil_blocks"]},
		{"marker_correlation_revocations", v.Counters["marker_correlation_revocations"]},
	} {
		fmt.Fprintf(w, "# TYPE trailglass_live_%s_total counter\ntrailglass_live_%s_total %d\n", m.name, m.name, m.n)
	}
	fmt.Fprintln(w, "# TYPE trailglass_live_detector_hits_total counter")
	for _, id := range slices.Sorted(maps.Keys(v.DetectorHits)) {
		fmt.Fprintf(w, "trailglass_live_detector_hits_total{detector=%q} %d\n", id, v.DetectorHits[id])
	}
	fmt.Fprintln(w, "# TYPE trailglass_live_d10_responses_skipped_total counter")
	for _, reason := range slices.Sorted(maps.Keys(v.D10ResponsesSkipped)) {
		fmt.Fprintf(w, "trailglass_live_d10_responses_skipped_total{reason=%q} %d\n", reason, v.D10ResponsesSkipped[reason])
	}
	fmt.Fprintln(w, "# TYPE trailglass_live_decide_duration_seconds histogram")
	var count uint64
	for _, b := range v.DecideDuration {
		count = b.Count
		fmt.Fprintf(w, "trailglass_live_decide_duration_seconds_bucket{le=%q} %d\n", b.UpperBound, count)
	}
	fmt.Fprintf(w, "trailglass_live_decide_duration_seconds_sum %g\ntrailglass_live_decide_duration_seconds_count %d\n", v.DecideDurationSum, count)
	fmt.Fprintf(w, "# TYPE trailglass_live_active_blocks gauge\ntrailglass_live_active_blocks %d\n", len(v.ActiveBlocks))
}
