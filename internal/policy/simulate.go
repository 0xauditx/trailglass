// Package policy performs offline set calculations. It has no enforcement client.
package policy

import (
	"errors"
	"time"

	"github.com/0xauditx/trailglass/internal/engine"
	"github.com/0xauditx/trailglass/internal/event"
	"github.com/0xauditx/trailglass/internal/state"
)

const (
	Network   = "network"
	Session   = "session"
	Qualified = "evidence_qualified"
	Benign    = "benign"
	Violation = "violation"

	Synthetic  = "synthetic"
	Historical = "historical"
	LiveShadow = "live_shadow"
)

type Labels map[state.Key]string
type SimulationReport struct {
	Strategy                       string `json:"strategy"`
	ObservedSessions               int    `json:"observed_sessions"`
	IdentifiableSessions           int    `json:"identifiable_sessions"`
	AffectedSessions               int    `json:"affected_sessions"`
	KnownBenignAffected            int    `json:"known_benign_affected"`
	KnownViolationAffected         int    `json:"known_violation_affected"`
	UnknownAffected                int    `json:"unknown_affected"`
	UnscopableEvents               int    `json:"unscopable_events"`
	IncompleteEvidenceCount        int    `json:"incomplete_evidence_count"`
	WithdrawnPlans                 int    `json:"withdrawn_plans"`
	EvaluationMode                 string `json:"evaluation_mode"`
	FirstDecisionMs                *int64 `json:"first_decision_ms,omitempty"`
	SimulatedRequestsAfterDecision int    `json:"simulated_requests_after_decision"`
	DryRun                         bool   `json:"dry_run"`
	RequiresApproval               bool   `json:"requires_approval"`
}

func (r SimulationReport) Validate() error {
	validStrategy := r.Strategy == Network || r.Strategy == Session || r.Strategy == Qualified
	validMode := r.EvaluationMode == Synthetic || r.EvaluationMode == Historical || r.EvaluationMode == LiveShadow
	// Subtract in stages to reject an overflowing sum as well as a mismatch.
	if !validStrategy || !validMode || !r.DryRun || !r.RequiresApproval ||
		r.IdentifiableSessions < 0 || r.IdentifiableSessions > r.ObservedSessions ||
		r.UnscopableEvents < 0 || r.IncompleteEvidenceCount < 0 || r.WithdrawnPlans < 0 ||
		r.FirstDecisionMs != nil && *r.FirstDecisionMs < 0 || r.SimulatedRequestsAfterDecision < 0 ||
		r.AffectedSessions < 0 || r.KnownBenignAffected < 0 || r.KnownViolationAffected < 0 || r.UnknownAffected < 0 ||
		r.KnownBenignAffected > r.AffectedSessions ||
		r.KnownViolationAffected > r.AffectedSessions-r.KnownBenignAffected ||
		r.UnknownAffected != r.AffectedSessions-r.KnownBenignAffected-r.KnownViolationAffected {
		return errors.New("invalid simulation report")
	}
	return nil
}

type decisions map[state.Key]time.Time

func (d decisions) first(k state.Key, at time.Time) {
	if old, ok := d[k]; !ok || at.Before(old) {
		d[k] = at
	}
}

// Simulation aggregates a finite offline run independently of audit retention.
// Memory scales with distinct signals and targets, not the revision history.
type Simulation struct {
	signals, sessions decisions
	bases             map[string]state.Key
	plans             map[string]engine.ContainmentPlan
	starts            map[string]time.Time
	incomplete        int
}

func NewSimulation() *Simulation {
	return &Simulation{
		signals: decisions{}, sessions: decisions{}, bases: map[string]state.Key{},
		plans: map[string]engine.ContainmentPlan{}, starts: map[string]time.Time{},
	}
}

// Sink consumes the engine's ordered revisions, including later retractions.
func (s *Simulation) Sink() engine.Sink {
	return engine.Sink{OnFinding: s.finding, OnPlan: s.plan}
}

func (s *Simulation) finding(f engine.Finding) {
	if f.IncompleteEvidence {
		s.incomplete++
	}
	delete(s.bases, f.FindingID)
	if f.SessionRef == "" {
		return
	}
	k := state.Key{Tenant: f.TenantRef, ID: f.SessionRef}
	s.signals.first(k, f.UpdatedAt)
	if f.Detector == "D01" || f.Detector == "D02" || f.Detector == "D03" {
		s.sessions.first(k, f.UpdatedAt)
	}
	if f.EligibleForPolicy && engine.Qualified(f) {
		s.bases[f.FindingID] = k
	}
}

func (s *Simulation) plan(p engine.ContainmentPlan) {
	prev := s.plans[p.PlanID]
	if prev.State != "active" || !prev.ExpiresAt.After(p.UpdatedAt) {
		s.starts[p.PlanID] = p.UpdatedAt
	}
	s.plans[p.PlanID] = p
}

// Simulate compares eager interventions at first signal against currently
// active, independently qualified plans in the supplied historical snapshot.
func Simulate(events []event.Event, snapshot engine.Snapshot, labels Labels) ([]SimulationReport, error) {
	s := NewSimulation()
	revisions := map[string]int{}
	for _, f := range snapshot.Findings {
		if !f.UpdatedAt.After(snapshot.Watermark) && f.Revision > revisions[f.FindingID] {
			revisions[f.FindingID] = f.Revision
			s.finding(f)
		}
	}
	for _, p := range snapshot.Plans {
		if !p.UpdatedAt.After(snapshot.Watermark) && p.Revision > s.plans[p.PlanID].Revision {
			s.plan(p)
		}
	}
	return s.Reports(events, snapshot.Watermark, labels, Historical)
}

// Reports takes accepted events only. Anonymous events are counted separately,
// never as a shared session. Network targeting requires a known network link.
// FirstDecisionMs is elapsed ingestion time from the first accepted event.
func (s *Simulation) Reports(events []event.Event, watermark time.Time, labels Labels, mode string) ([]SimulationReport, error) {
	base := SimulationReport{DryRun: true, RequiresApproval: true, EvaluationMode: mode, IncompleteEvidenceCount: s.incomplete}
	qualified := decisions{}
	for id, p := range s.plans {
		if p.State == "withdrawn" {
			base.WithdrawnPlans++
		}
		if !p.DryRun || !p.RequiresApproval || p.State != "active" || !p.ExpiresAt.After(watermark) {
			continue
		}
		k := state.Key{Tenant: p.TenantRef, ID: p.TargetRef}
		for _, ref := range p.EvidenceRefs {
			if basis, ok := s.bases[ref]; ok && basis == k {
				qualified.first(k, s.starts[id])
				break
			}
		}
	}

	var start time.Time
	observed, linked := map[state.Key]bool{}, map[state.Key]bool{}
	networks, shared := decisions{}, decisions{}
	for _, v := range events {
		at := event.Millis(v.ObservedAt)
		if at.After(watermark) {
			continue
		}
		if start.IsZero() || at.Before(start) {
			start = at
		}
		if v.SessionRef == "" {
			base.UnscopableEvents++
			continue
		}
		k := state.Key{Tenant: v.TenantRef, ID: v.SessionRef}
		observed[k] = true
		if v.NetworkRef != "" {
			linked[k] = true
			if signal, ok := s.signals[k]; ok {
				if signal.After(at) {
					at = signal
				}
				networks.first(state.Key{Tenant: v.TenantRef, ID: v.NetworkRef}, at)
			}
		}
	}
	for _, v := range events {
		if v.SessionRef == "" || event.Millis(v.ObservedAt).After(watermark) {
			continue
		}
		if at, ok := networks[state.Key{Tenant: v.TenantRef, ID: v.NetworkRef}]; ok {
			shared.first(state.Key{Tenant: v.TenantRef, ID: v.SessionRef}, at)
		}
	}
	base.ObservedSessions = len(observed)
	reports := make([]SimulationReport, 0, 3)
	for i, targets := range []decisions{shared, s.sessions, qualified} {
		r := base
		r.Strategy = []string{Network, Session, Qualified}[i]
		r.IdentifiableSessions = len(observed)
		if r.Strategy == Network {
			r.IdentifiableSessions = len(linked)
		}
		r.AffectedSessions = len(targets)
		for k, at := range targets {
			if !at.IsZero() && !start.IsZero() {
				ms := max(int64(0), at.UnixMilli()-start.UnixMilli())
				if r.FirstDecisionMs == nil || ms < *r.FirstDecisionMs {
					r.FirstDecisionMs = &ms
				}
			}
			switch labels[k] {
			case Benign:
				r.KnownBenignAffected++
			case Violation:
				r.KnownViolationAffected++
			default:
				r.UnknownAffected++
			}
		}
		for _, v := range events {
			if v.Kind != event.Request || v.SessionRef == "" || event.Millis(v.ObservedAt).After(watermark) {
				continue
			}
			at := targets[state.Key{Tenant: v.TenantRef, ID: v.SessionRef}]
			if r.Strategy == Network {
				at = networks[state.Key{Tenant: v.TenantRef, ID: v.NetworkRef}]
			}
			if !at.IsZero() && event.Millis(v.ObservedAt).After(at) {
				r.SimulatedRequestsAfterDecision++
			}
		}
		if err := r.Validate(); err != nil {
			return nil, err
		}
		reports = append(reports, r)
	}
	return reports, nil
}
