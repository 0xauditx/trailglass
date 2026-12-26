package engine

import (
	"slices"
	"strings"
	"time"

	"github.com/0xauditx/trailglass/internal/event"
	"github.com/0xauditx/trailglass/internal/evidence"
	"github.com/0xauditx/trailglass/internal/state"
)

func excluded(workload string) bool {
	switch strings.ToLower(workload) {
	case "health", "healthcheck", "health_check", "monitor", "monitoring", "link_preview", "preview", "linkpreview":
		return true
	}
	return false
}

func stage(route string) int {
	switch strings.ToLower(route) {
	case "discovery", "metadata":
		return 1
	case "config", "admin", "sensitive":
		return 2
	case "auth", "privilege", "privilege_boundary":
		return 3
	}
	return 0
}

func (e *Engine) progression(v event.Event, h *state.History) {
	if excluded(v.WorkloadClass) || stage(v.RouteGroup) != 3 {
		return
	}
	p := e.cfg.D01
	groups, errors, nonRetry := map[string]bool{}, map[string]bool{}, map[string]bool{}
	var refs []string
	next := 1
	history := h.Recent()
	slices.SortStableFunc(history, func(a, b state.Summary) int { return a.At.Compare(b.At) })
	for _, x := range history {
		if x.Kind != event.Request || excluded(x.Workload) || x.At.After(v.EventTime) || v.EventTime.Sub(x.At) > p.Window.Std() || stage(x.Route) == 0 {
			continue
		}
		if next == 1 && stage(x.Route) != 1 {
			continue
		}
		if stage(x.Route) == next {
			next++
		}
		groups[x.Route] = true
		if x.Status >= 400 {
			errors[x.Route] = true
		}
		if x.Workload != "retry" && x.Status != 429 && x.Status != 503 {
			nonRetry[x.Route] = true
		}
		refs = append(refs, x.ID)
	}
	if next == 4 && len(groups) >= p.DistinctGroups && len(errors) >= p.ErrorCount && len(nonRetry) >= p.MinNonRetryGroups {
		e.record(v, "D01", "behavioral_anomaly", "medium", refs, "rapid_multistage_errors", h.IncompleteEvidence)
	}
}

func (e *Engine) record(v event.Event, detector, kind, confidence string, refs []string, reason string, incomplete bool) {
	basis := v.EventID
	if detector == "D04" && v.SessionRef != "" {
		basis = v.IndicatorRef
	}
	id := evidence.ID("finding", v.TenantRef, v.SessionRef, kind, basis)
	if _, ok := e.findings.Get(state.Key{Tenant: v.TenantRef, ID: id}); ok {
		return
	}
	f := Finding{
		FindingID:          id,
		TenantRef:          v.TenantRef,
		SessionRef:         v.SessionRef,
		CredentialRef:      v.CredentialRef,
		Detector:           detector,
		Kind:               kind,
		State:              "active",
		Confidence:         confidence,
		TrustLevel:         v.TrustLevel,
		EvidenceRefs:       refs,
		ReasonCodes:        []string{reason},
		IncompleteEvidence: incomplete,
	}
	if kind == "confirmed_policy_violation" {
		f.PolicyRef = v.PolicyRef
	}
	if detector == "D04" {
		f.IndicatorRef = v.IndicatorRef
	}
	e.publish(f)
}

func (e *Engine) warning(v event.Event, issue string) {
	e.record(v, "D02", "marker_fanout_warning", "medium", []string{issue, v.EventID}, "marker_fanout_exceeded", false)
}

func (e *Engine) edge(edge evidence.EvidenceEdge) {
	if old, lost := e.audit.edges.push(edge, e.cfg.MaxAuditRecords); lost {
		e.auditLoss(old.TenantRef, state.Capacity)
	}
	if e.sink.OnEdge != nil {
		e.sink.OnEdge(cloneEdge(edge))
	}
	f := Finding{
		FindingID:          evidence.ID("flow", edge.EdgeID),
		Revision:           edge.Revision,
		TenantRef:          edge.TenantRef,
		SessionRef:         edge.ToSessionRef,
		Detector:           "D02",
		Kind:               "verified_information_flow",
		State:              edge.State,
		Confidence:         "medium",
		TrustLevel:         "trusted",
		EvidenceRefs:       []string{edge.EdgeID},
		ReasonCodes:        edge.ReasonCodes,
		IncompleteEvidence: edge.IncompleteEvidence,
	}
	if edge.State == evidence.Revoked || edge.State == evidence.Incomplete {
		f.State = "retracted"
	}
	e.publish(f)
}

// Qualified is the sole authorization matrix. Neither a supplied eligibility
// bit nor a corroborating edge grants permission to create a plan.
func Qualified(f Finding) bool {
	return VerifiedViolation(f) && event.ValidRef(f.SessionRef)
}

// VerifiedViolation checks the evidence only. It grants no session authority.
func VerifiedViolation(f Finding) bool {
	return f.Detector == "D03" && f.Kind == "confirmed_policy_violation" &&
		f.State == "active" && f.Confidence == "high" && event.ValidRef(f.PolicyRef) &&
		(f.TrustLevel == "trusted" || f.TrustLevel == "verified")
}

func (e *Engine) publish(f Finding) {
	key := state.Key{Tenant: f.TenantRef, ID: f.FindingID}
	previous, _ := e.findings.Get(key)
	// Flow revisions follow their edge even if the finding lookup was lost.
	f.Revision = max(previous+1, f.Revision)
	f.UpdatedAt = e.store.Now()
	f.EligibleForPolicy = Qualified(f)
	e.findings.Put(key, f.Revision, time.Time{})
	f.IncompleteEvidence = f.IncompleteEvidence || e.store.Incomplete(f.TenantRef)
	if old, lost := e.audit.findings.push(f, e.cfg.MaxAuditRecords); lost {
		e.auditLoss(old.TenantRef, state.Capacity)
	}
	if e.sink.OnFinding != nil {
		e.sink.OnFinding(cloneFinding(f))
	}
	if f.EligibleForPolicy || f.Kind == "verified_information_flow" && f.State != evidence.Provisional {
		e.recompute(f)
	}
}

const MaxPlanEvidenceRefs = 32

type planState struct {
	ContainmentPlan
	markers         int
	latestViolation int
}

// The first evidence reference is always the independent policy basis.
// Optional completed flow adds context only and never extends the plan TTL.
func (e *Engine) recompute(f Finding) {
	id := evidence.ID("plan", f.TenantRef, f.SessionRef, e.cfg.PolicyVersion)
	key := state.Key{Tenant: f.TenantRef, ID: id}
	p, exists := e.plans.Get(key)
	now := e.store.Now()
	active := exists && p.State == "active" && p.ExpiresAt.After(now)
	if Qualified(f) {
		if !exists {
			p.Revision = e.evictedPlanRevision
		}
		if !active {
			p = planState{ContainmentPlan: ContainmentPlan{
				PlanID: id, Revision: p.Revision, TenantRef: f.TenantRef,
				TargetRef: f.SessionRef, State: "active", PolicyVersion: e.cfg.PolicyVersion,
				DryRun: true, RequiresApproval: true,
				ReasonCodes: []string{"trusted_policy_violation"},
			}}
		}
		if slices.Contains(p.EvidenceRefs, f.FindingID) {
			return
		}
		p.EvidenceRefs = slices.Clone(p.EvidenceRefs)
		if len(p.EvidenceRefs) < MaxPlanEvidenceRefs {
			p.latestViolation = len(p.EvidenceRefs)
			p.EvidenceRefs = append(p.EvidenceRefs, f.FindingID)
		} else {
			// Keep corroboration and the new basis for the extended TTL.
			p.EvidenceRefs[p.latestViolation] = f.FindingID
		}
		p.ExpiresAt = now.Add(e.cfg.PlanTTL.Std())
	} else {
		if !active {
			return
		}
		i := slices.Index(p.EvidenceRefs, f.FindingID)
		if f.State == evidence.Complete {
			if i >= 0 || p.markers >= e.cfg.MaxEdgesPerSession || len(p.EvidenceRefs) >= MaxPlanEvidenceRefs {
				return
			}
			p.markers++
			p.EvidenceRefs = append(slices.Clone(p.EvidenceRefs), f.FindingID)
			p.ReasonCodes = []string{"trusted_policy_violation", "marker_corroboration"}
		} else {
			if i < 0 {
				return
			}
			p.markers--
			if i < p.latestViolation {
				p.latestViolation--
			}
			p.EvidenceRefs = slices.Delete(slices.Clone(p.EvidenceRefs), i, i+1)
			if p.markers == 0 {
				p.ReasonCodes = []string{"trusted_policy_violation", "marker_corroboration_removed"}
			}
			if len(p.EvidenceRefs) == 0 {
				p.EvidenceRefs = []string{f.FindingID} // retain the withdrawal basis
				p.State = "withdrawn"
				p.ReasonCodes = []string{"evidence_retracted"}
			}
		}
	}
	p.Revision++
	p.UpdatedAt = now
	e.plans.Put(key, p, p.ExpiresAt)
	if old, lost := e.audit.plans.push(p.ContainmentPlan, e.cfg.MaxAuditRecords); lost {
		e.auditLoss(old.TenantRef, state.Capacity)
	}
	if e.sink.OnPlan != nil {
		e.sink.OnPlan(clonePlan(p.ContainmentPlan))
	}
}
