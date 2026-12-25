package engine

import (
	"slices"

	"github.com/0xauditx/trailglass/internal/evidence"
	"github.com/0xauditx/trailglass/internal/state"
)

// Sink receives independent copies synchronously, in publication order.
// Callbacks must not reenter the engine.
type Sink struct {
	OnFinding func(Finding)
	OnEdge    func(evidence.EvidenceEdge)
	OnPlan    func(ContainmentPlan)
}

type tail[T any] struct {
	records []T
	next    int
}

// Count each displaced audit record and each lost lookup separately.
func (e *Engine) auditLoss(tenant string, why state.Removal) {
	e.store.AuditEvictions++
	e.store.Loss(state.Key{Tenant: tenant}, why)
}

func (t *tail[T]) push(v T, limit int) (T, bool) {
	if len(t.records) < limit {
		if len(t.records) == cap(t.records) {
			buf := make([]T, len(t.records), min(limit, max(1, 2*len(t.records))))
			copy(buf, t.records)
			t.records = buf
		}
		t.records = append(t.records, v)
		var zero T
		return zero, false
	}
	old := t.records[t.next]
	t.records[t.next] = v
	t.next = (t.next + 1) % limit
	return old, true
}

func (t *tail[T]) snapshot(clone func(T) T) []T {
	if len(t.records) == 0 {
		return nil
	}
	out := make([]T, len(t.records))
	for i := range out {
		out[i] = clone(t.records[(t.next+i)%len(t.records)])
	}
	return out
}

func cloneFinding(f Finding) Finding {
	f.EvidenceRefs = slices.Clone(f.EvidenceRefs)
	f.ReasonCodes = slices.Clone(f.ReasonCodes)
	return f
}

func cloneEdge(v evidence.EvidenceEdge) evidence.EvidenceEdge {
	v.EvidenceRefs = slices.Clone(v.EvidenceRefs)
	v.ReasonCodes = slices.Clone(v.ReasonCodes)
	return v
}

func clonePlan(p ContainmentPlan) ContainmentPlan {
	p.EvidenceRefs = slices.Clone(p.EvidenceRefs)
	p.ReasonCodes = slices.Clone(p.ReasonCodes)
	return p
}

// Snapshot returns each stream's retained tail, oldest revision first.
func (e *Engine) Snapshot() Snapshot {
	return Snapshot{
		Watermark: e.store.Now(),
		Counters:  e.store.Counters,
		Findings:  e.audit.findings.snapshot(cloneFinding),
		Edges:     e.audit.edges.snapshot(cloneEdge),
		Plans:     e.audit.plans.snapshot(clonePlan),
	}
}
