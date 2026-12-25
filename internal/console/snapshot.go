package console

import (
	"slices"
	"time"

	"github.com/0xauditx/trailglass/internal/engine"
	"github.com/0xauditx/trailglass/internal/event"
	"github.com/0xauditx/trailglass/internal/evidence"
	"github.com/0xauditx/trailglass/internal/policy"
	"github.com/0xauditx/trailglass/internal/replay"
	"github.com/0xauditx/trailglass/internal/state"
)

type Snapshot struct {
	replay.Result
	Mode         string        `json:"mode"`
	Events       []event.Event `json:"events"`
	Coverage     float64       `json:"identity_coverage"`
	Completeness float64       `json:"evidence_completeness"`
	Active       int           `json:"active_findings"`
	CI           int           `json:"ci_qa,omitempty"`
	Agents       int           `json:"authorized_agents,omitempty"`
	Truncated    bool          `json:"truncated"`
}

func tail[T any](list []T, n int) []T { return slices.Clone(list[max(0, len(list)-n):]) }

// Summarize latest revisions, retaining the audit history for the timeline.
// Event IDs are tenant-local. Flow findings point to edge IDs, then events.
func Build(mode string, r replay.Result, events []event.Event) Snapshot {
	s := Snapshot{Result: r, Mode: mode}
	if r.Counters.EventsProcessed > 0 {
		s.Coverage = 100 * float64(r.Counters.EventsProcessed-r.Counters.UnscopableEvents) / float64(r.Counters.EventsProcessed)
	}
	latest := map[string]engine.Finding{}
	for _, f := range r.Findings {
		latest[f.FindingID] = f
	}
	complete := 0
	for _, f := range latest {
		if f.State != "retracted" {
			s.Active++
		}
		if !f.IncompleteEvidence {
			complete++
		}
	}
	if len(latest) > 0 {
		s.Completeness = 100 * float64(complete) / float64(len(latest))
	}
	s.Findings = tail(r.Findings, 96)
	s.Edges = tail(r.Edges, 64)
	s.Plans = nil
	seen := map[string]bool{}
	for i := len(r.Plans) - 1; i >= 0 && len(s.Plans) < 64; i-- {
		p := r.Plans[i]
		if !seen[p.PlanID] && p.State == "active" && p.ExpiresAt.After(r.Watermark) {
			s.Plans = append(s.Plans, p)
		}
		seen[p.PlanID] = true
	}
	wanted := map[state.Key]bool{}
	for _, f := range s.Findings {
		for _, id := range f.EvidenceRefs {
			wanted[state.Key{Tenant: f.TenantRef, ID: id}] = true
		}
	}
	for _, e := range s.Edges {
		for _, id := range e.EvidenceRefs {
			wanted[state.Key{Tenant: e.TenantRef, ID: id}] = true
		}
	}
	for i := len(events) - 1; i >= 0 && len(s.Events) < 128; i-- {
		v := events[i]
		if wanted[state.Key{Tenant: v.TenantRef, ID: v.EventID}] || v.Kind == event.Observed || v.Kind == event.Issued || i >= len(events)-6 {
			s.Events = append(s.Events, v)
		}
	}
	slices.Reverse(s.Events)
	s.Truncated = len(r.Findings) > 96 || len(r.Edges) > 64 || len(seen) > len(s.Plans) && len(s.Plans) == 64 || r.Counters.AuditEvictions > 0
	return s
}

// LiveWindow keeps a bounded suffix of accepted events for the local simulator.
// Lifetime counters stay independent of the window. Do not reuse decisions
// predating the window to target a new holder of the same session ID.
type LiveWindow struct {
	events []event.Event
	next   int
}

const WindowLimit = 8192

func (w *LiveWindow) Add(v event.Event) {
	if len(w.events) < WindowLimit {
		w.events = append(w.events, v)
		return
	}
	w.events[w.next] = v
	w.next = (w.next + 1) % WindowLimit
}

func (w *LiveWindow) Snapshot(s engine.Snapshot, ttl time.Duration) (Snapshot, error) {
	events := make([]event.Event, 0, len(w.events))
	events = append(append(events, w.events[w.next:]...), w.events[:w.next]...)
	cutoff := s.Watermark.Add(-ttl)
	if len(events) > 0 && s.Counters.EventsProcessed > WindowLimit {
		cutoff = maxTime(cutoff, events[0].ObservedAt)
	}
	events = slices.DeleteFunc(events, func(v event.Event) bool { return v.ObservedAt.Before(cutoff) })
	s.Findings = slices.DeleteFunc(s.Findings, func(f engine.Finding) bool { return f.UpdatedAt.Before(cutoff) })
	s.Edges = slices.DeleteFunc(s.Edges, func(e evidence.EvidenceEdge) bool { return e.UpdatedAt.Before(cutoff) })
	s.Plans = slices.DeleteFunc(s.Plans, func(p engine.ContainmentPlan) bool { return p.UpdatedAt.Before(cutoff) })
	reports, err := policy.Simulate(events, s, nil)
	if err != nil {
		return Snapshot{}, err
	}
	for i := range reports {
		reports[i].EvaluationMode = policy.LiveShadow
	}
	snap := Build("LIVE", replay.Result{Snapshot: s, Reports: reports}, events)
	snap.Truncated = snap.Truncated || s.Counters.EventsProcessed > WindowLimit
	return snap, nil
}

func maxTime(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}
