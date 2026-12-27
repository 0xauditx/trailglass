package enforce

import (
	"slices"
	"sync"
	"time"
)

// DecisionRecord contains opaque references only. No paths, raw identities,
// credential fields or user-supplied text enter the audit stream.
type DecisionRecord struct {
	// Transport-only settlement data is never serialized into the audit stream.
	ReservedCost   int64         `json:"-"`
	BudgetRouteKey any           `json:"-"`
	BudgetWindow   time.Duration `json:"-"`
	// Live console metadata. The NDJSON logger projects its own closed schema.
	BudgetScope       string    `json:"budget_scope,omitempty"`
	BudgetUnit        string    `json:"budget_unit,omitempty"`
	RetryAfterSeconds int64     `json:"retry_after_seconds,omitempty"`
	Outcome           string    `json:"outcome,omitempty"`
	JA4               string    `json:"ja4,omitempty"`
	DecidedAt         time.Time `json:"decided_at"`
	DecisionID        string    `json:"decision_id"`
	TenantRef         string    `json:"tenant_ref"`
	Mode              Mode      `json:"mode"`
	Action            Action    `json:"action"`
	WouldAction       Action    `json:"would_action"`
	Scope             Scope     `json:"scope"`
	TargetRef         string    `json:"target_ref"`
	DetectorID        string    `json:"detector_id"`
	RouteAllowanceID  string    `json:"route_allowance_id,omitempty"`
	ExemptionID       string    `json:"exemption_id,omitempty"`
	ReasonCodes       []string  `json:"reason_codes"`
	EvidenceRefs      []string  `json:"evidence_refs"`
	PolicyVersion     string    `json:"policy_version"`
	ExpiresAt         time.Time `json:"expires_at"`
	Degraded          bool      `json:"degraded"`
	IssuedMarkerRef   string    `json:"issued_marker_ref,omitempty"`
}

func (d DecisionRecord) Clone() DecisionRecord {
	d.ReasonCodes = slices.Clone(d.ReasonCodes)
	d.EvidenceRefs = slices.Clone(d.EvidenceRefs)
	return d
}

type Audit struct {
	mu          sync.RWMutex
	limit, next int
	records     []DecisionRecord
}

func NewAudit(limit int) *Audit { return &Audit{limit: max(1, limit)} }
func (a *Audit) Add(d DecisionRecord) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.records) < a.limit {
		a.records = append(a.records, d.Clone())
		return
	}
	a.records[a.next] = d.Clone()
	a.next = (a.next + 1) % a.limit
}

func (a *Audit) List() []DecisionRecord {
	a.mu.RLock()
	defer a.mu.RUnlock()
	out := make([]DecisionRecord, len(a.records))
	for i := range out {
		out[i] = a.records[(a.next+i)%len(out)].Clone()
	}
	return out
}
