package policy

import (
	"encoding/json"
	"math"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/0xauditx/trailglass/internal/engine"
	"github.com/0xauditx/trailglass/internal/event"
	"github.com/0xauditx/trailglass/internal/state"
)

var now = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

func reviewPlan() engine.ContainmentPlan {
	return engine.ContainmentPlan{
		PlanID:           "plan",
		Revision:         1,
		TenantRef:        "t",
		TargetRef:        "bad",
		PolicyVersion:    "v1",
		State:            "active",
		UpdatedAt:        now,
		ExpiresAt:        now.Add(time.Minute),
		EvidenceRefs:     []string{"confirmed"},
		ReasonCodes:      []string{"trusted_policy_violation"},
		DryRun:           true,
		RequiresApproval: true,
	}
}

func TestDryRunExport(t *testing.T) {
	p := reviewPlan()
	for _, format := range []string{Canonical, Nginx, Envoy, Cloudflare, Webhook} {
		b, err := Export(format, p)
		if err != nil {
			t.Fatal(err)
		}
		if format == Nginx {
			if !strings.HasPrefix(string(b), "# dry-run") || !strings.Contains(string(b), "<bad>") {
				t.Fatal("header")
			}
			for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
				if !strings.HasPrefix(line, "# ") {
					t.Fatal("active directive")
				}
			}
			b = []byte(strings.TrimPrefix(strings.Split(string(b), "\n")[2], "# "))
		} else if format != Canonical && !strings.Contains(string(b), "dry_run_review_only") {
			t.Fatal("missing mode")
		}
		var got engine.ContainmentPlan
		if json.Unmarshal(b, &got) != nil ||
			!got.DryRun ||
			!got.RequiresApproval ||
			got.PlanID != p.PlanID ||
			got.Revision != 1 ||
			got.TargetRef != "bad" ||
			len(got.EvidenceRefs) != 1 ||
			got.ExpiresAt != p.ExpiresAt {
			t.Fatal("review fields")
		}
	}
	for _, change := range []func(*engine.ContainmentPlan){func(p *engine.ContainmentPlan) { p.DryRun = false }, func(p *engine.ContainmentPlan) { p.RequiresApproval = false }, func(p *engine.ContainmentPlan) { p.TargetRef = "x\nunsafe" }, func(p *engine.ContainmentPlan) { p.TargetRef = "192.0.2.1" }, func(p *engine.ContainmentPlan) { p.EvidenceRefs = nil }} {
		bad := reviewPlan()
		change(&bad)
		if _, err := Export(Nginx, bad); err == nil {
			t.Fatal("unsafe export")
		}
	}
	if _, err := Export("other", p); err == nil {
		t.Fatal("unknown format")
	}
}

func TestCollateralAndUnknown(t *testing.T) {
	p := reviewPlan()
	s := engine.Snapshot{Watermark: now, Findings: []engine.Finding{
		{TenantRef: "t", SessionRef: "bad", Detector: "D03", Kind: "confirmed_policy_violation", Revision: 1, FindingID: "confirmed", PolicyRef: "rule", Confidence: "high", TrustLevel: "verified", State: "active", EligibleForPolicy: true},
		{TenantRef: "t", SessionRef: "ci", Detector: "D01", Revision: 1, FindingID: "anomaly"},
		{TenantRef: "t", SessionRef: "flow", Detector: "D02", Revision: 1, FindingID: "edge"},
		{TenantRef: "t", SessionRef: "flow", Detector: "D02", Revision: 2, FindingID: "edge", State: "retracted"},
		{TenantRef: "t", SessionRef: "intel", Detector: "D04", Revision: 1, FindingID: "indicator"},
	}, Plans: []engine.ContainmentPlan{p}}
	var events []event.Event
	labels := Labels{state.Key{Tenant: "t", ID: "bad"}: Violation, state.Key{Tenant: "t", ID: "ci"}: Benign}
	for _, id := range []string{"bad", "ci", "flow", "intel"} {
		events = append(events, event.Event{TenantRef: "t", SessionRef: id, NetworkRef: "nat", ObservedAt: now})
	}
	for i := 0; i < 100; i++ {
		id := strconv.Itoa(i)
		labels[state.Key{Tenant: "t", ID: id}] = Benign
		events = append(events, event.Event{TenantRef: "t", SessionRef: id, NetworkRef: "nat", ObservedAt: now})
	}
	events = append(events, event.Event{TenantRef: "other", SessionRef: "another", NetworkRef: "nat", ObservedAt: now}, event.Event{TenantRef: "t", SessionRef: "future", NetworkRef: "nat", ObservedAt: now.Add(time.Second)})
	r, err := Simulate(events, s, labels)
	if err != nil ||
		r[0].AffectedSessions != 104 ||
		r[0].KnownBenignAffected != 101 ||
		r[0].UnknownAffected != 2 ||
		r[1].AffectedSessions != 3 ||
		r[2].AffectedSessions != 1 ||
		r[2].KnownViolationAffected != 1 {
		t.Fatal(r, err)
	}
	r, err = Simulate(events, s, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range r {
		if v.UnknownAffected != v.AffectedSessions || v.KnownBenignAffected != 0 || v.KnownViolationAffected != 0 {
			t.Fatal("assumed labels")
		}
	}
	r[0].UnknownAffected++
	if r[0].Validate() == nil {
		t.Fatal("invariant")
	}
	p.Revision++
	p.State = "withdrawn"
	s.Plans = append(s.Plans, p)
	r, err = Simulate(events, s, nil)
	if err != nil || r[2].AffectedSessions != 0 || r[2].WithdrawnPlans != 1 || r[2].FirstDecisionMs != nil {
		t.Fatal("withdrawn")
	}
	s.Plans = s.Plans[:1]
	s.Watermark = p.ExpiresAt
	r, err = Simulate(events, s, nil)
	if err != nil || r[2].AffectedSessions != 0 {
		t.Fatal("expiry")
	}
}

func TestSimulationMetricsAndValidation(t *testing.T) {
	for _, mode := range []string{Synthetic, Historical, LiveShadow} {
		reports, err := NewSimulation().Reports(nil, now, nil, mode)
		if err != nil || reports[0].EvaluationMode != mode {
			t.Fatal(reports, err)
		}
		b, err := json.Marshal(reports[0])
		if err != nil || strings.Contains(string(b), "first_decision_ms") {
			t.Fatal("no decision", err)
		}
	}
	r := SimulationReport{Strategy: Session, EvaluationMode: Historical, DryRun: true, RequiresApproval: true,
		ObservedSessions: math.MaxInt, IdentifiableSessions: math.MaxInt, AffectedSessions: math.MaxInt, KnownBenignAffected: math.MaxInt - 2, KnownViolationAffected: 1, UnknownAffected: 1}
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	negative := int64(-1)
	for _, change := range []func(*SimulationReport){
		func(v *SimulationReport) {
			v.KnownViolationAffected = math.MaxInt
			v.KnownBenignAffected = math.MaxInt
			v.UnknownAffected = 2
			v.AffectedSessions = 0
		},
		func(v *SimulationReport) { v.ObservedSessions-- },
		func(v *SimulationReport) { v.IdentifiableSessions = -1 },
		func(v *SimulationReport) { v.UnscopableEvents = -1 },
		func(v *SimulationReport) { v.IncompleteEvidenceCount = -1 },
		func(v *SimulationReport) { v.WithdrawnPlans = -1 },
		func(v *SimulationReport) { v.SimulatedRequestsAfterDecision = -1 },
		func(v *SimulationReport) { v.FirstDecisionMs = &negative },
		func(v *SimulationReport) { v.DryRun = false },
		func(v *SimulationReport) { v.RequiresApproval = false },
		func(v *SimulationReport) { v.EvaluationMode = "other" },
	} {
		bad := r
		change(&bad)
		if bad.Validate() == nil {
			t.Fatal("accepted invalid report", bad)
		}
	}
}

func TestPlanExportReferenceLimit(t *testing.T) {
	p := reviewPlan()
	for i := 1; i <= 32; i++ {
		p.EvidenceRefs = append(p.EvidenceRefs, strconv.Itoa(i))
		if _, err := Export(Canonical, p); (err != nil) != (i == 32) {
			t.Fatal(i, err)
		}
	}
}
