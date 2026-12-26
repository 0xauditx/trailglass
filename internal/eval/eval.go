// Package eval measures fixed defensive regression cases on isolated IPv4 loopback servers.
package eval

import (
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/live"
	"github.com/0xauditx/trailglass/internal/remediate"
	"github.com/0xauditx/trailglass/internal/rules"
	"github.com/0xauditx/trailglass/internal/shield"
	"github.com/0xauditx/trailglass/internal/store"
)

const disclosure = "Measured on local loopback evaluation harness only; validate in shadow mode on production traffic before enforcing."

type Report struct {
	Passed     bool       `json:"passed"`
	Scenarios  []Scenario `json:"scenarios"`
	Disclosure string     `json:"disclosure"`
}

type Scenario struct {
	ID                  string   `json:"id"`
	Name                string   `json:"name"`
	Passed              bool     `json:"passed"`
	Failures            []string `json:"failures,omitempty"`
	RequestsSent        int      `json:"requests_sent"`
	OriginHits          int      `json:"origin_hits"` // S5 counts the simulated write separately from its replay.
	ReplayOriginHits    int      `json:"replay_origin_hits"`
	TotalOriginHits     int      `json:"total_origin_hits"`
	OriginRecords       int      `json:"records_delivered_by_origin"`
	Challenged          int      `json:"challenged"`
	Blocked             int      `json:"blocked"`
	BlockedAtRequest    int      `json:"blocked_at_request,omitempty"`
	TimeToBlockMS       float64  `json:"time_to_block_ms,omitempty"`
	DynamicIPRemediated bool     `json:"dynamic_ip_remediated,omitempty"`
	ProxyMITMSuspected  bool     `json:"proxy_mitm_suspected,omitempty"`
	JA4CContradiction   bool     `json:"ja4c_browser_contradiction,omitempty"`
	RecordsAttempted    int      `json:"records_attempted,omitempty"`
	RecordsDelivered    int      `json:"records_delivered,omitempty"`
	RecordsPrevented    int      `json:"records_prevented"`
	RecordsInspected    int      `json:"records_inspected,omitempty"`
	ResponseWebhook     bool     `json:"response_webhook,omitempty"`
	MCPStatus           int      `json:"mcp_status,omitempty"`
	MCPWebhook          bool     `json:"mcp_webhook,omitempty"`
	RemediationDrops    uint64   `json:"remediation_drops"`
	IntrospectionStatus int      `json:"introspection_status,omitempty"`
	BatchOriginHits     *int     `json:"batch_origin_hits,omitempty"`
	BodyPreserved       bool     `json:"body_preserved,omitempty"`
	WriteStatus         int      `json:"write_status,omitempty"`
	ReplayStatus        int      `json:"replay_status,omitempty"`
	CrossWorkerEdge     bool     `json:"cross_worker_edge,omitempty"`
	*Benign
}

type Benign struct {
	BenignDisrupted   int     `json:"benign_disrupted"`
	FalsePositiveRate float64 `json:"false_positive_rate"`
	P50MS             float64 `json:"p50_ms"`
	P99MS             float64 `json:"p99_ms"`
	OverheadP50MS     float64 `json:"overhead_p50_ms"`
	OverheadP99MS     float64 `json:"overhead_p99_ms"`
}

func (s *Scenario) check(ok bool, message string) {
	if !ok {
		s.Failures = append(s.Failures, message)
	}
}

// Count actual response observations, independently of requested page sizes.
type measuredBudget struct {
	store.BudgetStore
	records atomic.Int64
}

func (b *measuredBudget) Settle(ctx context.Context, tenant, scope, route string, window time.Duration, reserved, actual int64) (int64, error) {
	used, err := b.BudgetStore.Settle(ctx, tenant, scope, route, window, reserved, actual)
	if err == nil {
		b.records.Add(actual)
	}
	return used, err
}

type harness struct {
	mode       enforce.Mode
	ctx        context.Context
	front      *httptest.Server
	origin     origin
	receiver   receiver
	geo        string
	coord      *live.Coordinator
	actions    *remediate.Dispatcher
	budget     measuredBudget
	sent       atomic.Int64
	challenged atomic.Int64
	blocked    atomic.Int64
}

func Run(ctx context.Context) (Report, error) {
	return runMode(ctx, enforce.ModeEnforce)
}

func runMode(ctx context.Context, mode enforce.Mode) (Report, error) {
	report := Report{Passed: true, Disclosure: disclosure}
	for i, tc := range []struct {
		name string
		run  func(*harness, *Scenario) error
	}{
		{"D08 Path sweep", pathSweep},
		{"D09/D07 Tools + JA4_c", toolchains},
		{"D10 Gzip pagination", pagination},
		{"D10 GraphQL", graphql},
		{"D06/D02 Decoy", decoy},
		{"Office NAT + CI", benign},
		{"D11 MCP Guard", mcpGuard},
	} {
		if err := ctx.Err(); err != nil {
			return Report{}, err
		}
		s := Scenario{ID: fmt.Sprintf("S%d", i+1), Name: tc.name}
		if err := evaluate(ctx, mode, &s, tc.run); err != nil {
			return Report{}, fmt.Errorf("%s: %w", s.ID, err)
		}
		s.Passed = len(s.Failures) == 0
		report.Passed = report.Passed && s.Passed
		report.Scenarios = append(report.Scenarios, s)
	}
	return report, nil
}

// Separate state per case keeps network windows, receipts and origin counts
// independent. Close the coordinator before draining the dispatcher.
func evaluate(parent context.Context, mode enforce.Mode, s *Scenario, run func(*harness, *Scenario) error) (err error) {
	ctx, cancel := context.WithTimeout(parent, 20*time.Second)
	defer cancel()
	dir, err := os.MkdirTemp("", "trailglass-eval-")
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, os.RemoveAll(dir)) }()
	db, err := store.OpenFile(dir, 512)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, db.Close()) }()
	blocks, err := store.NewSyncedBlocks(ctx, db, 0)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, blocks.Close()) }()
	pack, err := rules.Load("")
	if err != nil {
		return err
	}
	h := &harness{ctx: ctx, mode: mode, geo: filepath.Join(dir, "deny.geo")}
	h.budget.BudgetStore = db
	h.receiver.sessionBlock = make(chan string, 1)
	mock, err := loopback(&h.receiver, false)
	if err != nil {
		return err
	}
	defer mock.Close()
	resolver := remediate.NewIPResolver(128)
	h.actions, err = remediate.Open(remediate.Config{
		EnableApply: true, Resolver: resolver, Journal: filepath.Join(dir, "actions.jsonl"),
		Cloudflare: &remediate.CloudflareConfig{BaseURL: mock.URL, Tenant: "local", AccountID: "local", ListID: "deny", APIToken: "fixture", AllowDynamicIP: true},
		Blockfile:  &remediate.BlockfileConfig{Tenant: "local", Scope: enforce.Network, Path: h.geo, Format: "geo", AllowDynamicIP: true},
		Notify:     []remediate.NotifyConfig{{Kind: "generic", URL: mock.URL + "/notify"}},
	})
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, h.actions.Close()) }()
	h.coord, err = live.New(live.Options{
		Mode: mode, Rules: pack, StoreBackend: "file", Budgets: &h.budget, SyncedBlocks: blocks,
		NetworkRemediation: true, OnAction: h.actions.OnAction, Timeout: time.Second,
	})
	if err != nil {
		return err
	}
	defer h.coord.Close()
	upstream, err := loopback(&h.origin, false)
	if err != nil {
		return err
	}
	defer upstream.Close()
	proxy, err := shield.New(upstream.URL, shield.Config{
		Tenant: "local", Rules: pack, EnableSimulatedWrites: true, IPResolver: resolver, Nonces: db,
		SessionCookie: "sid", WorkloadHeader: "X-Workload", TrustedProxies: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
	}, h.coord)
	if err != nil {
		return err
	}
	defer proxy.Close()
	h.front, err = loopback(proxy, true)
	if err != nil {
		return err
	}
	defer h.front.Close()
	if err = run(h, s); err != nil {
		return err
	}
	snap := h.coord.Snapshot()
	s.RequestsSent = int(h.sent.Load())
	s.TotalOriginHits = int(h.origin.hits.Load())
	s.OriginHits = s.TotalOriginHits - s.ReplayOriginHits
	s.OriginRecords = int(h.origin.records.Load())
	s.Challenged, s.Blocked = int(h.challenged.Load()), int(h.blocked.Load())
	s.check(s.Challenged == int(snap.Challenged) && s.Blocked == int(snap.Blocked), "HTTP outcomes differ from Shield counters")
	s.check(snap.Degraded == 0, "degraded decisions")
	for _, key := range []string{"observation_drops", "action_drops", "invalid_events", "store_errors", "store_sync_error", "block_capacity_errors"} {
		s.check(snap.Counters[key] == 0, key)
	}
	h.coord.Close()
	if err = h.actions.Wait(ctx); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		s.check(false, "remediation failed or dropped")
	}
	s.RemediationDrops = h.actions.Dropped()
	s.check(s.RemediationDrops == 0, "dropped remediations")
	return ctx.Err()
}

func decided(snap live.LiveSnapshot, detector, reason string, action enforce.Action) bool {
	for _, d := range snap.RecentDecisions {
		if d.DetectorID == detector && d.Action == action && slices.Contains(d.ReasonCodes, reason) {
			return true
		}
	}
	return false
}

type response struct {
	status  int
	header  http.Header
	body    []byte
	elapsed time.Duration
}

func (h *harness) send(path, body string, headers http.Header) (response, error) {
	h.sent.Add(1)
	r, err := exchange(h.ctx, h.front, path, body, headers)
	switch r.status {
	case http.StatusTooManyRequests:
		h.challenged.Add(1)
	case http.StatusForbidden:
		h.blocked.Add(1)
	}
	return r, err
}

func exchange(ctx context.Context, server *httptest.Server, path, body string, headers http.Header) (response, error) {
	method := "GET"
	if body != "" {
		method = "POST"
	}
	req, err := http.NewRequestWithContext(ctx, method, server.URL+path, strings.NewReader(body))
	if err != nil {
		return response{}, err
	}
	req.Header = headers.Clone()
	if body != "" && req.Header.Get("Content-Type") == "" {
		req.Header.Set("Content-Type", "application/json")
	}
	start := time.Now()
	resp, err := server.Client().Do(req)
	if err != nil {
		return response{}, err
	}
	defer resp.Body.Close()
	var stream io.Reader = resp.Body
	if resp.Header.Get("Content-Encoding") == "gzip" {
		gz, err := gzip.NewReader(resp.Body)
		if err != nil {
			return response{}, err
		}
		defer gz.Close()
		stream = gz
	}
	data, err := io.ReadAll(io.LimitReader(stream, 1<<20+1))
	if err != nil {
		return response{}, err
	}
	if len(data) > 1<<20 {
		return response{}, errors.New("oversized evaluation response")
	}
	return response{resp.StatusCode, resp.Header, data, time.Since(start)}, nil
}
