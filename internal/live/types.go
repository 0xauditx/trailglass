// Package live coordinates tenant-sharded, single-owner defense state.
package live

import (
	"time"

	"github.com/0xauditx/trailglass/internal/config"
	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/engine"
	"github.com/0xauditx/trailglass/internal/evidence"
)

// Only trusted ingress adapters set validity or workload flags. All references
// are opaque. RawPath is transient and never crosses the audit boundary.
type RequestFacts struct {
	fingerprint         string
	Tenant              string    `json:"tenant"`
	RequestID           string    `json:"request_id"`
	ObservedAt          time.Time `json:"observed_at"`
	Method              string    `json:"method"`
	RawPath             string    `json:"raw_path"`
	RouteTemplate       string    `json:"route_template"`
	RouteGroup          string    `json:"route_group"`
	ObjectID            string    `json:"object_id"`
	SessionRef          string    `json:"session_ref"`
	ActorRef            string    `json:"actor_ref"`
	NetworkRef          string    `json:"network_ref"`
	JA4                 string    `json:"ja4"`
	UAClass             string    `json:"ua_class"`
	HeaderMismatch      bool      `json:"header_mismatch"`
	WorkloadClass       string    `json:"workload_class"`
	HoneyKeyRef         string    `json:"honey_key_ref"`
	HoneyKeyValid       bool      `json:"honey_key_valid"`
	MarkerRef           string    `json:"marker_ref"`
	MarkerValid         bool      `json:"marker_valid"`
	PoWPassed           bool      `json:"pow_passed"`
	IsDecoyRoute        bool      `json:"is_decoy_route"`
	IsChallengeEligible bool      `json:"is_challenge_eligible"`
	IssuedMarkerRef     string    `json:"issued_marker_ref,omitempty"`
	MarkerExpiresAt     time.Time `json:"marker_expires_at,omitempty"`
}

type ResponseFacts struct {
	FingerprintRef     string    `json:"fingerprint_ref,omitempty"`
	Tenant             string    `json:"tenant"`
	RequestID          string    `json:"request_id"`
	ObservedAt         time.Time `json:"observed_at"`
	SessionRef         string    `json:"session_ref"`
	NetworkRef         string    `json:"network_ref"`
	RouteTemplate      string    `json:"route_template"`
	RouteGroup         string    `json:"route_group"`
	ObjectID           string    `json:"object_id"`
	Status             int       `json:"status"`
	PolicyViolationRef string    `json:"policy_violation_ref"`
	TrustedViolation   bool      `json:"trusted_violation"`
	Method             string    `json:"method,omitempty"`
	WorkloadClass      string    `json:"workload_class,omitempty"`
	ActorRef           string    `json:"actor_ref,omitempty"`
}

type Decision = enforce.DecisionRecord
type LiveSnapshot struct {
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
	Engine          config.Config
	Mode            enforce.Mode
	FailOpen        bool
	Timeout         time.Duration
	QueueSize       int
	SweepThreshold  int
	DenialThreshold int
	SweepWindow     time.Duration
	// Called outside workers with an independent copy. Must be concurrency-safe.
	OnAction func(Decision)
}
