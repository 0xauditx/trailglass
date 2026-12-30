// Package live coordinates tenant-sharded, single-owner defense state.
package live

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/0xauditx/trailglass/internal/config"
	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/engine"
	"github.com/0xauditx/trailglass/internal/evidence"
	"github.com/0xauditx/trailglass/internal/history"
	"github.com/0xauditx/trailglass/internal/inspect"
	"github.com/0xauditx/trailglass/internal/rules"
	"github.com/0xauditx/trailglass/internal/store"
)

// Only trusted ingress adapters set validity or workload flags. All references
// are opaque. RawPath is transient and never crosses the audit boundary.
type RequestFacts struct {
	ExemptionID          string   `json:"-"`
	ExemptDetectors      []string `json:"-"`
	pack                 *rules.Snapshot
	admittedMode         enforce.Mode
	routeAllowanceID     string
	mcpBaseRoute         string
	mcpControl           bool
	GraphQLRoute         bool          `json:"-"`
	PathHash             uint64        `json:"path_hash"`
	ToolFamily           string        `json:"tool_family"`
	ScannerDetected      bool          `json:"scanner_detected"`
	ProxyMITMSuspected   bool          `json:"proxy_mitm_suspected"`
	MatchedProfiles      []string      `json:"matched_profiles"`
	PaginationStep       string        `json:"pagination_step"`
	PageSize             int           `json:"page_size"`
	GraphQLIntrospection bool          `json:"graphql_introspection"`
	GraphQLAliases       int           `json:"graphql_aliases"`
	MCPSessionRef        string        `json:"-"`
	MCPResourceReads     int           `json:"mcp_resource_reads"`
	MCPDetected          bool          `json:"mcp_detected"`
	MCPBatchSize         int           `json:"mcp_batch_size"`
	MCPToolCalls         int           `json:"mcp_tool_calls"`
	MCPEnumCalls         int           `json:"mcp_enum_calls"`
	MCPTruncated         bool          `json:"mcp_truncated"`
	MCPToolNames         []string      `json:"-"`
	MCPToolCounts        []int         `json:"-"`
	MCPOverflowBlocked   bool          `json:"-"`
	MCPOverflowSensitive int           `json:"-"`
	IsSimulatedWrite     bool          `json:"is_simulated_write"`
	ReservedCost         int64         `json:"-"`
	BudgetRouteKey       any           `json:"-"`
	BudgetWindow         time.Duration `json:"-"`
	fingerprint          string
	Tenant               string    `json:"tenant"`
	RequestID            string    `json:"request_id"`
	ObservedAt           time.Time `json:"observed_at"`
	Method               string    `json:"method"`
	RawPath              string    `json:"raw_path"`
	RouteTemplate        string    `json:"route_template"`
	RouteGroup           string    `json:"route_group"`
	ObjectID             string    `json:"object_id"`
	SessionRef           string    `json:"session_ref"`
	CredentialRef        string    `json:"credential_ref,omitempty"`
	ActorRef             string    `json:"actor_ref"`
	NetworkRef           string    `json:"network_ref"`
	JA4                  string    `json:"ja4"`
	UAClass              string    `json:"ua_class"`
	HeaderMismatch       bool      `json:"header_mismatch"`
	WorkloadClass        string    `json:"workload_class"`
	HoneyKeyRef          string    `json:"honey_key_ref"`
	HoneyKeyValid        bool      `json:"honey_key_valid"`
	MarkerRef            string    `json:"marker_ref"`
	MarkerValid          bool      `json:"marker_valid"`
	PoWPassed            bool      `json:"pow_passed"`
	IsDecoyRoute         bool      `json:"is_decoy_route"`
	BrowserNavigation    bool      `json:"-"`
	IsChallengeEligible  bool      `json:"is_challenge_eligible"`
	IssuedMarkerRef      string    `json:"issued_marker_ref,omitempty"`
	MarkerExpiresAt      time.Time `json:"marker_expires_at,omitempty"`
}

type ResponseFacts struct {
	ExemptionID           string   `json:"-"`
	ExemptDetectors       []string `json:"-"`
	ja4                   string
	paginationStep        string
	excludeProfile        bool
	mcpBaseRoute          string
	mcpControl            bool
	PathHash              uint64        `json:"path_hash"`
	BytesObserved         int64         `json:"bytes_observed"`
	RecordCount           int           `json:"record_count"`
	SensitiveKeyHits      int           `json:"sensitive_key_hits"`
	SensitiveFieldDensity float64       `json:"sensitive_field_density"`
	Truncated             bool          `json:"truncated"`
	SkippedReason         string        `json:"skipped_reason"`
	ReservedCost          int64         `json:"-"`
	BudgetRouteKey        any           `json:"-"`
	BudgetWindow          time.Duration `json:"-"`
	FingerprintRef        string        `json:"fingerprint_ref,omitempty"`
	Tenant                string        `json:"tenant"`
	RequestID             string        `json:"request_id"`
	ObservedAt            time.Time     `json:"observed_at"`
	SessionRef            string        `json:"session_ref"`
	CredentialRef         string        `json:"credential_ref,omitempty"`
	NetworkRef            string        `json:"network_ref"`
	RouteTemplate         string        `json:"route_template"`
	RouteGroup            string        `json:"route_group"`
	ObjectID              string        `json:"object_id"`
	Status                int           `json:"status"`
	PolicyViolationRef    string        `json:"policy_violation_ref"`
	TrustedViolation      bool          `json:"trusted_violation"`
	Method                string        `json:"method,omitempty"`
	WorkloadClass         string        `json:"workload_class,omitempty"`
	ActorRef              string        `json:"actor_ref,omitempty"`
}

type Decision = enforce.DecisionRecord
type DurationBucket struct {
	UpperBound string `json:"le"`
	Count      uint64 `json:"count"`
}

type LiveSnapshot struct {
	RouteAllowanceScope   string            `json:"route_allowance_scope"`
	ActiveRouteAllowances []RouteAllowance  `json:"active_route_allowances"`
	UpstreamErrors        map[string]uint64 `json:"upstream_errors"`
	DetectorHits          map[string]uint64 `json:"detector_hits"`
	D10ResponsesSkipped   map[string]uint64 `json:"d10_responses_skipped"`
	DecideDuration        []DurationBucket  `json:"decide_duration_seconds_bucket"`
	DecideDurationSum     float64           `json:"decide_duration_seconds_sum"`

	RulesVersion       string                  `json:"rules_version"`
	RulesHash          string                  `json:"rules_hash"`
	StoreBackend       string                  `json:"store_backend"`
	BlockTTLSeconds    int64                   `json:"block_ttl_seconds"`
	SharedStore        bool                    `json:"shared_store"`
	StoreStats         *store.RedisStats       `json:"-"`
	Mode               enforce.Mode            `json:"mode"`
	RPS                float64                 `json:"rps"`
	TotalRequests      uint64                  `json:"total_requests"`
	Allowed            uint64                  `json:"allowed"`
	Blocked            uint64                  `json:"blocked"`
	Challenged         uint64                  `json:"challenged"`
	PoWSolved          uint64                  `json:"pow_solved"`
	DecoyIsolated      uint64                  `json:"decoy_isolated"`
	Degraded           uint64                  `json:"degraded"`
	ActiveBlocks       []enforce.Block         `json:"active_blocks"`
	RecentDecisions    []Decision              `json:"recent_decisions"`
	Findings           []engine.Finding        `json:"findings"`
	Edges              []evidence.EvidenceEdge `json:"edges"`
	BlastRadiusSummary map[string]int          `json:"blast_radius_summary"`
	Counters           map[string]uint64       `json:"counters"`
}

type Options struct {
	// RequestOnly disables leases when the ingress cannot report responses.
	RequestOnly bool
	// History is caller-owned. Close after the coordinator drains its workers.
	History *history.Writer
	// Log may run on a shard. It must copy retained data and never block.
	AuditLog interface {
		Log(Decision)
		Dropped() uint64
	}

	SyncedBlocks       *store.SyncedBlocks
	Budgets            store.BudgetStore
	Rules              *rules.Snapshot
	NetworkRemediation bool
	StoreBackend       string
	Engine             config.Config
	Mode               enforce.Mode
	FailOpen           bool
	Timeout            time.Duration
	QueueSize          int
	SweepThreshold     int
	DenialThreshold    int
	SweepWindow        time.Duration
	// Called outside workers with an independent copy. Must be concurrency-safe.
	OnAction func(Decision)
}

// Generic fact exports retain the HTTP template. The validated tool label
// belongs only in the budget, profile and allowance views.
func (f RequestFacts) MarshalJSON() ([]byte, error) {
	type wire RequestFacts
	if f.mcpBaseRoute != "" {
		f.RouteTemplate = f.mcpBaseRoute
	}
	return json.Marshal(wire(f))
}

func (f ResponseFacts) MarshalJSON() ([]byte, error) {
	type wire ResponseFacts
	if f.mcpBaseRoute != "" {
		f.RouteTemplate = f.mcpBaseRoute
	}
	return json.Marshal(wire(f))
}

// SetRequestSignals copies the bounded inspection result used by both the edge and rules test.
func (f *RequestFacts) SetRequestSignals(hints inspect.RequestSignals) {
	if f.mcpBaseRoute != "" {
		f.RouteTemplate, f.mcpBaseRoute = f.mcpBaseRoute, ""
	}
	if tool := hints.MCPSingleTool; tool != "" && f.RouteTemplate != "" {
		route := strings.TrimSuffix(f.RouteTemplate, "/") + "/tool/" + tool
		if budgetTemplate(route) {
			f.mcpBaseRoute, f.RouteTemplate = f.RouteTemplate, route
		}
	}
	f.PaginationStep, f.PageSize = hints.PaginationStep, hints.PageSize
	f.GraphQLIntrospection, f.GraphQLAliases = hints.GraphQLIntrospection, hints.GraphQLAliases
	f.mcpControl = hints.MCPControl
	f.MCPDetected, f.MCPBatchSize, f.MCPTruncated = hints.MCPDetected, hints.MCPBatchSize, hints.MCPTruncated
	f.MCPToolCalls, f.MCPEnumCalls, f.MCPResourceReads = hints.MCPToolCalls, hints.MCPEnumCalls, hints.MCPResourceReads
	f.MCPToolNames, f.MCPToolCounts = hints.MCPToolNames, hints.MCPToolCounts
	f.MCPOverflowBlocked, f.MCPOverflowSensitive = hints.MCPOverflowBlocked, hints.MCPOverflowSensitive
}

func (f RequestFacts) Response() ResponseFacts {
	return ResponseFacts{
		mcpBaseRoute: f.mcpBaseRoute, mcpControl: f.mcpControl,
		ExemptionID: f.ExemptionID, ExemptDetectors: f.ExemptDetectors,
		ja4: f.JA4, paginationStep: f.PaginationStep, excludeProfile: f.IsDecoyRoute || f.HoneyKeyValid || f.MarkerValid || f.GraphQLIntrospection,
		PathHash: f.PathHash, ReservedCost: f.ReservedCost, BudgetRouteKey: f.BudgetRouteKey, BudgetWindow: f.BudgetWindow,
		Tenant: f.Tenant, RequestID: f.RequestID, SessionRef: f.SessionRef, CredentialRef: f.CredentialRef, NetworkRef: f.NetworkRef, FingerprintRef: f.FingerprintRef(),
		ActorRef: f.ActorRef, Method: f.Method, RouteTemplate: f.RouteTemplate, RouteGroup: f.RouteGroup,
		ObjectID: f.ObjectID, WorkloadClass: f.WorkloadClass,
	}
}
