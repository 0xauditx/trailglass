// Package history records a bounded, pseudonymous stream of D10 metering
// facts. The stream cannot authorize requests or restore a live budget.
package history

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"path"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/0xauditx/trailglass/internal/budget"
	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/rules"
)

const (
	Version           = "1.0"
	InspectionVersion = "2"
	CaptureHeader     = "capture_header"
	RequestAdmit      = "request_admit"
	LedgerReserve     = "ledger_reserve"
	LedgerSettle      = "ledger_settle"
	ResponseObserve   = "response_observe"
	Unmapped          = "unmapped"
	Template          = "route_template"
	Override          = "route_override"
)

var ErrInvalid = errors.New("invalid budget history")

// Keep inspection keys, exemption predicates and all unrelated detectors
// out of the capture. A changed counting rule cannot be reapplied to facts.
type Policy struct {
	InspectionVersion string        `json:"inspection_version,omitempty"`
	Window            time.Duration `json:"window_ns"`
	BlockScope        string        `json:"block_scope"`
	APIWarning        string        `json:"api_warning"`
	rules.Limits
	MaxInflight       int                   `json:"max_inflight_per_scope"`
	GraphQLBlock      bool                  `json:"graphql_block_introspection"`
	GraphQLMaxAliases int                   `json:"graphql_max_aliases"`
	Overrides         []rules.RouteOverride `json:"route_overrides"`
	CollectionHash    string                `json:"collection_hash"`
	ExemptionHash     string                `json:"exemption_hash"`
}

func digest(v any) string {
	b, _ := json.Marshal(v) // Only string lists and validated rule predicates.
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func Project(s *rules.Snapshot) Policy {
	b := s.Behaviors()
	e := b.ExfilBudget
	slices.Sort(e.CollectionKeys)
	// An explicit list, even the same eight names, excludes scoped envelopes.
	collectionHash := digest(e.CollectionKeys)
	if !e.DefaultCollectionMode {
		collectionHash = digest(struct{ Explicit []string }{e.CollectionKeys})
	}
	if e.RouteOverrides == nil {
		e.RouteOverrides = []rules.RouteOverride{}
	}
	var exemptions []rules.Exemption
	for _, x := range b.Exemptions {
		if slices.Contains(x.Detectors, "D10") {
			// Descriptions and IDs do not affect which requests match.
			x.ID, x.Reason, x.Detectors = "", "", nil
			exemptions = append(exemptions, x)
		}
	}
	return Policy{Window: time.Duration(e.Window), BlockScope: e.BlockScope, APIWarning: e.APIWarning, Limits: e.Limits, MaxInflight: e.MaxInflightPerScope,
		GraphQLBlock: e.GraphQLBlockIntrospection, GraphQLMaxAliases: e.GraphQLMaxAliases, Overrides: e.RouteOverrides,
		InspectionVersion: InspectionVersion, CollectionHash: collectionHash, ExemptionHash: digest(exemptions)}
}

func (p Policy) Budget() rules.ExfilBudget {
	return rules.ExfilBudget{Window: rules.Window(p.Window), BlockScope: p.BlockScope, APIWarning: p.APIWarning, Limits: p.Limits,
		MaxInflightPerScope: p.MaxInflight, GraphQLBlockIntrospection: p.GraphQLBlock, GraphQLMaxAliases: p.GraphQLMaxAliases, RouteOverrides: p.Overrides}
}

func safeRoute(s string) bool {
	if len(s) > 1024 || !strings.HasPrefix(s, "/") || strings.ContainsAny(s, "?#%@\\") || strings.IndexFunc(s, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
		return false
	}
	if clean := path.Clean(s); clean != s && clean+"/" != s {
		return false
	}
	for part := range strings.SplitSeq(s, "/") {
		if _, err := netip.ParseAddr(strings.Trim(part, "[]")); err == nil {
			return false
		}
		if _, err := netip.ParseAddrPort(part); err == nil {
			return false
		}
	}
	return true
}

type Header struct {
	Type          string        `json:"type"`
	Version       string        `json:"schema_version"`
	InstanceID    string        `json:"instance_id"`
	KeyEpoch      string        `json:"key_epoch"`
	Segment       uint64        `json:"segment"`
	RulesHash     string        `json:"rules_hash"`
	D10           Policy        `json:"d10"`
	RouteCapacity int           `json:"route_capacity"`
	PlanTTL       time.Duration `json:"plan_ttl_ns"`
	Mode          enforce.Mode  `json:"mode"`
	Started       time.Time     `json:"started_at"`
	Dropped       uint64        `json:"dropped_events"`
	LastSequence  uint64        `json:"last_sequence"`
	Sealed        bool          `json:"sealed"`
}

type Mapping struct {
	Route  string `json:"route"`
	Source string `json:"mapping_source"`
}

type Manifest struct {
	Version string             `json:"schema_version"`
	Routes  map[string]Mapping `json:"routes"`
}

type Request struct {
	Scope   enforce.Scope `json:"identity_scope"`
	Client  string        `json:"client_ref"`
	RouteID string        `json:"route_id"`
	Mapping
	budget.Facts
	RouteAllowanceApplied bool `json:"route_allowance_applied,omitempty"`
	Exempt                bool `json:"d10_exempt"`
	Ledger                bool `json:"ledger"`
}

type Response struct {
	Records   int   `json:"records"`
	Bytes     int64 `json:"bytes"`
	Status    int   `json:"status"`
	Truncated bool  `json:"truncated"`
	Skipped   bool  `json:"skipped"`
}

type Event struct {
	Type      string         `json:"type"`
	Sequence  uint64         `json:"sequence"`
	At        time.Time      `json:"at"`
	Monotonic time.Duration  `json:"monotonic_ns"`
	RequestID string         `json:"request_id"`
	Request   *Request       `json:"request,omitempty"`
	Response  *Response      `json:"response,omitempty"`
	Records   int            `json:"settled_records,omitempty"`
	Reserved  bool           `json:"reserved,omitempty"`
	Action    enforce.Action `json:"action,omitempty"`
	Outcome   string         `json:"outcome,omitempty"`
	Degraded  bool           `json:"degraded,omitempty"`
}

// A random key lives for one process epoch only. Domains are fixed constants.
// No unhashed request fields are ever enqueued.
func (w *Writer) ref(domain, value string) string {
	mac := hmac.New(sha256.New, w.key[:])
	mac.Write([]byte("trailglass.history.v1/" + domain + "\x00"))
	mac.Write([]byte(value))
	return hex.EncodeToString(mac.Sum(nil))
}

func validOutcome(o string) bool {
	switch o {
	case "", "warning_only", "challenge_issued", "would_challenge", "route_limited", "would_route_limit", "identity_blocked", "would_identity_block":
		return true
	}
	return false
}

func (w *Writer) Admit(id string, client enforce.Target, route string, f budget.Facts, exempt, ledger bool, pack *rules.Snapshot, d enforce.DecisionRecord) {
	if !validOutcome(d.Outcome) {
		w.Drop()
		return
	}
	if f.PaginationStep != "" {
		f.PaginationStep = w.ref("page", f.PaginationStep)
	}
	if f.Method != "GET" && f.Method != "POST" {
		f.Method = "other"
	}
	m := Mapping{Unmapped, Unmapped}
	if w.templates[route] {
		m = Mapping{route, Template}
	} else if prefix, _ := budget.EffectiveLimitsForRoute(route, pack.DetectorRules().ExfilBudget); prefix != "" && safeRoute(prefix) {
		m = Mapping{prefix, Override}
	}
	r := &Request{Scope: client.Scope, Client: w.ref("client", client.Tenant+"\x00"+string(client.Scope)+"\x00"+client.Ref),
		RouteID: w.ref("route", route), Mapping: m, Facts: f, RouteAllowanceApplied: d.RouteAllowanceID != "", Exempt: exempt, Ledger: ledger}
	w.offer(item{Event: Event{Type: RequestAdmit, RequestID: w.ref("request", id), Request: r, Action: d.Action, Outcome: d.Outcome, Degraded: d.Degraded}, pack: pack, mode: d.Mode})
}

func (w *Writer) Reserve(id string, reserved bool, d enforce.DecisionRecord) {
	if !validOutcome(d.Outcome) {
		w.Drop()
		return
	}
	w.offer(item{Event: Event{Type: LedgerReserve, RequestID: w.ref("request", id), Reserved: reserved, Action: d.Action, Outcome: d.Outcome, Degraded: d.Degraded}})
}

func (w *Writer) Settle(id string, records int, reserved bool) {
	w.offer(item{Event: Event{Type: LedgerSettle, RequestID: w.ref("request", id), Records: max(0, records), Reserved: reserved}})
}

func (w *Writer) Observe(id string, r Response) {
	w.offer(item{Event: Event{Type: ResponseObserve, RequestID: w.ref("request", id), Response: &r}})
}
