// Package engine is a single-owner, passive correlation engine.
package engine

import (
	"slices"
	"time"

	"github.com/0xauditx/trailglass/internal/config"
	"github.com/0xauditx/trailglass/internal/event"
	"github.com/0xauditx/trailglass/internal/evidence"
	"github.com/0xauditx/trailglass/internal/state"
)

type Finding struct {
	FindingID          string    `json:"finding_id"`
	Revision           int       `json:"revision"`
	TenantRef          string    `json:"tenant_ref"`
	SessionRef         string    `json:"session_ref,omitempty"`
	CredentialRef      string    `json:"-"`
	Detector           string    `json:"detector"`
	Kind               string    `json:"kind"`
	State              string    `json:"state"`
	Confidence         string    `json:"confidence"`
	TrustLevel         string    `json:"trust_level"`
	PolicyRef          string    `json:"policy_ref,omitempty"`
	IndicatorRef       string    `json:"indicator_ref,omitempty"`
	UpdatedAt          time.Time `json:"updated_at"`
	EvidenceRefs       []string  `json:"evidence_refs"`
	ReasonCodes        []string  `json:"reason_codes"`
	EligibleForPolicy  bool      `json:"eligible_for_policy"`
	IncompleteEvidence bool      `json:"incomplete_evidence"`
}

type ContainmentPlan struct {
	PlanID           string    `json:"plan_id"`
	Revision         int       `json:"revision"`
	TenantRef        string    `json:"tenant_ref"`
	TargetRef        string    `json:"target_ref"`
	PolicyVersion    string    `json:"policy_version"`
	State            string    `json:"state"`
	UpdatedAt        time.Time `json:"updated_at"`
	ExpiresAt        time.Time `json:"expires_at"`
	EvidenceRefs     []string  `json:"evidence_refs"`
	ReasonCodes      []string  `json:"reason_codes"`
	DryRun           bool      `json:"dry_run"`
	RequiresApproval bool      `json:"requires_approval"`
}

type Snapshot struct {
	Watermark time.Time               `json:"watermark"`
	Counters  state.Counters          `json:"counters"`
	Findings  []Finding               `json:"findings"`
	Edges     []evidence.EvidenceEdge `json:"edges"`
	Plans     []ContainmentPlan       `json:"plans"`
}

type Engine struct {
	cfg   config.Config
	store *state.Store
	graph *evidence.Graph
	sink  Sink
	audit struct {
		findings tail[Finding]
		edges    tail[evidence.EvidenceEdge]
		plans    tail[ContainmentPlan]
	}
	findings *state.Cache[int]
	plans    *state.Cache[planState]
	// After lookup loss a cache miss may be a returning plan. Never
	// reuse an already published (plan_id, revision) pair.
	evictedPlanRevision int
	indicators          map[string]config.Indicator
}

func New(c config.Config) (*Engine, error) {
	return NewWithSink(c, Sink{})
}

func NewWithSink(c config.Config, sink Sink) (*Engine, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	c.D03.Routes = slices.Clone(c.D03.Routes)
	e := &Engine{cfg: c, sink: sink, indicators: map[string]config.Indicator{}}
	for _, i := range c.D04.Indicators {
		e.indicators[i.IndicatorID] = i
	}
	e.store = state.New(c, func(k state.Key) { e.graph.SessionLost(k) })
	// Lookup state is capacity-bound. Plan validity is checked at recomputation.
	e.findings = state.NewCache(c.MaxAuditRecords, c.MaxTenantShare, func(k state.Key, _ int, r state.Removal) {
		e.auditLoss(k.Tenant, r)
	})
	e.plans = state.NewCache(c.MaxAuditRecords, c.MaxTenantShare, func(k state.Key, p planState, r state.Removal) {
		e.evictedPlanRevision = max(e.evictedPlanRevision, p.Revision)
		e.auditLoss(k.Tenant, r)
	})
	e.graph = evidence.New(c, e.store, e.edge, e.warning)
	return e, nil
}

func (e *Engine) AdvanceClock(t time.Time) {
	e.store.VirtualClock.Advance(t)
	e.graph.Advance()
	e.store.Advance(t)
}

func (e *Engine) ProcessJSON(data []byte) error {
	if len(data) > e.cfg.EventMaxBytes {
		return event.ErrInvalid
	}
	ev, err := event.ParseEvent(data)
	if err != nil {
		return err
	}
	return e.Process(ev)
}

func (e *Engine) Process(ev event.Event) error {
	v, err := ev.Normalize()
	if err != nil {
		return err
	}
	e.AdvanceClock(v.ObservedAt)
	h, ok := e.store.Accept(v)
	if !ok {
		return nil
	}
	switch v.Kind {
	case event.Request:
		if v.SessionRef != "" || v.CredentialRef != "" {
			e.progression(v, h)
		}
		if !slices.Contains(e.cfg.D03.Routes, v.RouteGroup) {
			break
		}
		fallthrough
	case event.Tripwire:
		e.record(v, "D03", "tripwire_observation", "medium", []string{v.EventID}, "registered_tripwire", h.IncompleteEvidence)
	case event.Issued, event.Observed:
		e.graph.Process(v)
	case event.Violation:
		if v.Trusted() {
			e.record(v, "D03", "confirmed_policy_violation", "high", []string{v.EventID}, "trusted_policy_violation", h.IncompleteEvidence)
		}
	case event.Intel:
		i, ok := e.indicators[v.IndicatorRef]
		if ok && !v.EventTime.Before(i.PublishedAt) && v.EventTime.Before(i.ExpiresAt) && !e.store.Now().Before(i.PublishedAt) && e.store.Now().Before(i.ExpiresAt) {
			e.record(v, "D04", "intel_context", "low", []string{v.EventID}, "local_indicator_match", h.IncompleteEvidence)
		}
	}
	return nil
}

func (e *Engine) MarkerStatus(tenant, ref string) (string, bool) {
	return e.graph.Status(state.Key{Tenant: tenant, ID: ref})
}

func (e *Engine) Incomplete(tenant string) bool { return e.store.Incomplete(tenant) }
func (e *Engine) Counters() state.Counters      { return e.store.Counters }
