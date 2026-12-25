package engine

import (
	"encoding/json"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/0xauditx/trailglass/internal/config"
	"github.com/0xauditx/trailglass/internal/event"
	"github.com/0xauditx/trailglass/internal/evidence"
)

var base = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

func input(kind, session string, n int) event.Event {
	now := base.Add(time.Duration(n) * time.Second)
	v := event.Event{
		SchemaVersion: "1.0",
		TenantRef:     "t",
		ActorRef:      session,
		SessionRef:    session,
		Source:        "local",
		Kind:          kind,
		TrustLevel:    "trusted",
		EventID:       fmt.Sprintf("e%d", n),
		ObservedAt:    now,
		EventTime:     now,
	}
	switch kind {
	case event.Request:
		v.Method = "GET"
		v.Status = 403
		v.RouteGroup = "trip"
	case event.Violation:
		v.PolicyRef = "rule"
	case event.Intel:
		v.IndicatorRef = "indicator"
	case event.Issued:
		exp := now.Add(15 * time.Minute)
		v.MarkerExpiresAt = &exp
		v.MarkerRef = "marker"
	case event.Observed:
		v.MarkerRef = "marker"
	}
	return v
}

func makeEngine(t *testing.T) *Engine {
	t.Helper()
	c := config.Default()
	c.D03.Routes = []string{"trip"}
	c.D04.Indicators = []config.Indicator{{IndicatorID: "indicator", SourceTitle: "Local", SourceURL: "https://example.org/info", PublishedAt: base, ExpiresAt: base.Add(time.Minute), Confidence: .8, License: "CC0"}}
	e, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func feed(t *testing.T, e *Engine, vs ...event.Event) {
	t.Helper()
	for _, v := range vs {
		if err := e.Process(v); err != nil {
			t.Fatal(err)
		}
	}
}

func progression(workload string, routes ...string) []event.Event {
	var events []event.Event
	for i, r := range routes {
		v := input(event.Request, "b", i)
		v.WorkloadClass = workload
		v.RouteGroup = r
		events = append(events, v)
	}
	return events
}

func TestDetectorPermissionMatrix(t *testing.T) {
	trusted := input(event.Violation, "b", 1)
	untrusted := trusted
	untrusted.TrustLevel = "untrusted"
	verified := trusted
	verified.TrustLevel = "verified"
	for _, tc := range []struct {
		name, kind string
		events     []event.Event
		allowed    bool
	}{
		{"D01", "behavioral_anomaly", progression("ci", "metadata", "admin", "auth"), false},
		{"D02", "verified_information_flow", []event.Event{input(event.Issued, "a", 0), input(event.Observed, "b", 1)}, false},
		{"D02-warning", "marker_fanout_warning", []event.Event{input(event.Issued, "a", 0), input(event.Observed, "b", 1), input(event.Observed, "c", 2)}, false},
		{"D03-tripwire", "tripwire_observation", []event.Event{input(event.Request, "b", 1)}, false},
		{"D03-untrusted", "", []event.Event{untrusted}, false},
		{"D03-trusted", "confirmed_policy_violation", []event.Event{trusted}, true},
		{"D03-verified", "confirmed_policy_violation", []event.Event{verified}, true},
		{"D04", "intel_context", []event.Event{input(event.Intel, "b", 1), input(event.Intel, "b", 2), input(event.Intel, "other", 60)}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := makeEngine(t)
			feed(t, e, tc.events...)
			e.AdvanceClock(base.Add(time.Minute))
			s := e.Snapshot()
			found := tc.kind == ""
			for _, f := range s.Findings {
				found = found || f.Kind == tc.kind
				if f.EligibleForPolicy != tc.allowed || Qualified(f) != tc.allowed {
					t.Fatal("permission")
				}
			}
			if !found || (len(s.Plans) > 0) != tc.allowed {
				t.Fatal("decision", s)
			}
			if tc.name == "D04" && (len(s.Findings) != 1 || s.Findings[0].Confidence != "low" || len(s.Edges) > 0) {
				t.Fatal("intel amplification")
			}
			if tc.allowed && (!s.Plans[0].DryRun || !s.Plans[0].RequiresApproval || s.Plans[0].State != "active") {
				t.Fatal("unsafe")
			}
		})
	}
}

func TestNoProgression(t *testing.T) {
	storm := make([]string, 100)
	for i := range storm {
		storm[i] = "auth"
	}
	for _, vs := range [][]event.Event{progression("", storm...), progression("", "metadata", "config", "config"), progression("monitoring", "metadata", "admin", "auth"), progression("healthcheck", "metadata", "admin", "auth"), progression("link_preview", "metadata", "admin", "auth"), progression("retry", "metadata", "admin", "auth"), progression("", "auth", "config", "metadata")} {
		e := makeEngine(t)
		feed(t, e, vs...)
		if len(e.Snapshot().Findings) > 0 {
			t.Fatal("false positive")
		}
	}
}

func TestIndependentViolationAndLateRevocation(t *testing.T) {
	for _, before := range []bool{true, false} {
		e := makeEngine(t)
		feed(t, e, input(event.Issued, "a", 0), input(event.Observed, "b", 1))
		if before {
			feed(t, e, input(event.Violation, "b", 2))
		}
		e.AdvanceClock(base.Add(time.Minute))
		old := e.Snapshot()
		if len(old.Edges) != 2 || old.Edges[1].State != evidence.Complete {
			t.Fatal("window")
		}
		late := input(event.Observed, "c", 3)
		late.ObservedAt = base.Add(70 * time.Second)
		feed(t, e, late, late)
		if !before {
			feed(t, e, input(event.Violation, "b", 71))
		}
		s := e.Snapshot()
		if len(s.Edges) != 3 ||
			s.Edges[2].State != "revoked" ||
			s.Edges[2].Revision != 3 ||
			s.Counters.DuplicatesDropped != 1 ||
			s.Counters.LateEvents != 1 ||
			s.Counters.MarkerCorrelationRevocations != 1 {
			t.Fatal("case 9", s)
		}
		var hasViolation, hasRetraction bool
		for _, f := range s.Findings {
			if f.Kind == "confirmed_policy_violation" && f.SessionRef == "b" && f.State == "active" {
				hasViolation = true
			}
			if f.Kind == "verified_information_flow" && f.Revision == 3 && f.State == "retracted" {
				hasRetraction = true
			}
		}
		last := s.Plans[len(s.Plans)-1]
		if !hasViolation || !hasRetraction || last.State != "active" || last.TargetRef != "b" || len(last.EvidenceRefs) != 1 {
			t.Fatal("case 4", s)
		}
		if before && (len(s.Plans) != 3 ||
			len(s.Plans[1].EvidenceRefs) != 2 ||
			last.Revision != 3 ||
			!slices.Equal(last.EvidenceRefs, s.Plans[0].EvidenceRefs) ||
			!last.ExpiresAt.Equal(s.Plans[0].ExpiresAt)) {
			t.Fatal("plan recomputation")
		}
		s.Edges[0].ReasonCodes[0] = "changed"
		s.Plans[0].EvidenceRefs[0] = "changed"
		s.Findings[0].EvidenceRefs[0] = "changed"
		fresh := e.Snapshot()
		if fresh.Edges[0].ReasonCodes[0] == "changed" || fresh.Plans[0].EvidenceRefs[0] == "changed" || fresh.Findings[0].EvidenceRefs[0] == "changed" {
			t.Fatal("mutable snapshot")
		}
	}
}

func TestIngress(t *testing.T) {
	e := makeEngine(t)
	v := input(event.Violation, "b", 1)
	v.PolicyRef = ""
	if e.Process(v) == nil {
		t.Fatal("missing policy")
	}
	if e.ProcessJSON(make([]byte, 16385)) == nil || e.ProcessJSON([]byte("{}")) == nil {
		t.Fatal("invalid input")
	}
	v = input(event.Issued, "a", 1)
	v.TrustLevel = "untrusted"
	b, _ := json.Marshal(v)
	if err := e.ProcessJSON(b); err != nil {
		t.Fatal(err)
	}
	feed(t, e, input(event.Observed, "b", 2))
	if len(e.Snapshot().Edges) > 0 {
		t.Fatal("untrusted issuer")
	}
}

func TestBoundedAuditStreamsEveryRevision(t *testing.T) {
	const limit, total = 7, 10000
	c := config.Default()
	c.MaxAuditRecords, c.MaxTenantShare = limit, 1
	c.MaxActiveSessions, c.MaxActiveActors, c.MaxDedupIDs = 64, 64, 128
	var findings, plans int
	var latest string
	e, err := NewWithSink(c, Sink{
		OnFinding: func(f Finding) {
			if f.EvidenceRefs[0] != fmt.Sprintf("e%d", findings) || f.Revision != 1 {
				t.Fatal("missing or reordered finding", findings)
			}
			latest = f.FindingID
			findings++
			f.EvidenceRefs[0], f.ReasonCodes[0] = "changed", "changed"
		},
		OnPlan: func(p ContainmentPlan) {
			if p.TargetRef != fmt.Sprintf("s%d", plans) || p.EvidenceRefs[0] != latest {
				t.Fatal("missing or reordered plan", plans)
			}
			plans++
			p.EvidenceRefs[0], p.ReasonCodes[0] = "changed", "changed"
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < total; i++ {
		feed(t, e, input(event.Violation, fmt.Sprintf("s%d", i), i))
	}
	s := e.Snapshot()
	if findings != total || plans != total || len(s.Findings) != limit || len(s.Plans) != limit ||
		cap(e.audit.plans.records) != limit || cap(e.audit.findings.records) != limit ||
		e.findings.Len() != limit || e.plans.Len() != limit || s.Counters.AuditEvictions != 4*(total-limit) ||
		!e.Incomplete("t") || !s.Findings[limit-1].IncompleteEvidence {
		t.Fatal(findings, plans, s.Counters)
	}
	for i, p := range s.Plans {
		f := s.Findings[i]
		if p.TargetRef != fmt.Sprintf("s%d", total-limit+i) || f.EvidenceRefs[0] != fmt.Sprintf("e%d", total-limit+i) ||
			p.EvidenceRefs[0] != f.FindingID || p.ReasonCodes[0] == "changed" || f.ReasonCodes[0] == "changed" {
			t.Fatal("tail order or mutation", i)
		}
	}
}

func TestEdgeSinkAndEvictedFlowRevision(t *testing.T) {
	c := config.Default()
	c.MaxAuditRecords = 1
	var edges, flows []int
	e, err := NewWithSink(c, Sink{
		OnEdge: func(v evidence.EvidenceEdge) {
			edges = append(edges, v.Revision)
			v.EvidenceRefs[0], v.ReasonCodes[0] = "changed", "changed"
		},
		OnFinding: func(f Finding) {
			if f.Kind == "verified_information_flow" {
				flows = append(flows, f.Revision)
				if f.ReasonCodes[0] == "changed" {
					t.Fatal("edge callback mutated flow")
				}
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	feed(t, e, input(event.Issued, "a", 0), input(event.Observed, "b", 1), input(event.Violation, "b", 2))
	e.AdvanceClock(base.Add(time.Minute))
	feed(t, e, input(event.Observed, "c", 61))
	s := e.Snapshot()
	if !slices.Equal(edges, []int{1, 2, 3}) || !slices.Equal(edges, flows) || len(s.Edges) != 1 ||
		s.Edges[0].EvidenceRefs[0] != "e0" || s.Edges[0].ReasonCodes[0] == "changed" || s.Plans[0].Revision != 3 {
		t.Fatal(edges, flows, s)
	}
}

func TestRepeatedViolationPreservesCorroboration(t *testing.T) {
	e := makeEngine(t)
	feed(t, e, input(event.Issued, "a", 0), input(event.Observed, "b", 1), input(event.Violation, "b", 2))
	e.AdvanceClock(base.Add(time.Minute))
	v := input(event.Violation, "b", 61)
	feed(t, e, v, v)
	s := e.Snapshot()
	if len(s.Plans) != 3 {
		t.Fatal(s.Plans)
	}
	first, flow, last := s.Plans[0], s.Plans[1], s.Plans[2]
	if len(first.EvidenceRefs) != 1 || len(flow.EvidenceRefs) != 2 || !first.ExpiresAt.Equal(flow.ExpiresAt) ||
		!slices.Equal(last.EvidenceRefs, append(slices.Clone(flow.EvidenceRefs), s.Findings[3].FindingID)) ||
		!slices.Equal(flow.ReasonCodes, last.ReasonCodes) || !slices.Contains(last.ReasonCodes, "marker_corroboration") ||
		!last.ExpiresAt.Equal(v.ObservedAt.Add(e.cfg.PlanTTL.Std())) {
		t.Fatal(s.Plans)
	}
	feed(t, e, input(event.Observed, "c", 62))
	p := e.Snapshot().Plans[3]
	if !slices.Equal(p.EvidenceRefs, []string{first.EvidenceRefs[0], s.Findings[3].FindingID}) || !p.ExpiresAt.Equal(last.ExpiresAt) {
		t.Fatal("revocation lost independent evidence", p)
	}
	for i := 63; i < 105; i++ {
		feed(t, e, input(event.Violation, "b", i))
	}
	s = e.Snapshot()
	p = s.Plans[len(s.Plans)-1]
	if len(p.EvidenceRefs) != 32 || p.EvidenceRefs[0] != first.EvidenceRefs[0] || !slices.Contains(p.EvidenceRefs, s.Findings[len(s.Findings)-1].FindingID) {
		t.Fatal(p)
	}
	feed(t, e, input(event.Violation, "b", 1500))
	s = e.Snapshot()
	if len(s.Plans[len(s.Plans)-1].EvidenceRefs) != 1 {
		t.Fatal("expired evidence carried forward")
	}
}

func TestUnscopableAndObservedEvents(t *testing.T) {
	e := makeEngine(t)
	feed(t, e, input(event.Issued, "issuer", 0))
	for i, kind := range []string{event.Request, event.Tripwire, event.Intel, event.Observed, event.Violation} {
		v := input(kind, "", i+1)
		v.NetworkRef = "network"
		if kind == event.Tripwire {
			v.TrustLevel = "observed"
		}
		feed(t, e, v)
	}
	v := input(event.Violation, "session", 6)
	v.TrustLevel = "observed"
	feed(t, e, v)
	s := e.Snapshot()
	if s.Counters.UnscopableEvents != 5 || len(s.Edges) != 0 || len(s.Plans) != 0 || len(s.Findings) != 4 {
		t.Fatal(s)
	}
	for _, f := range s.Findings {
		if f.EligibleForPolicy || Qualified(f) || f.SessionRef != "" {
			t.Fatal(f)
		}
	}
	if f := s.Findings[1]; f.Detector != "D03" || f.Kind != "tripwire_observation" || f.Confidence != "medium" || f.TrustLevel != "observed" {
		t.Fatal(f)
	}
}

func TestReturningPlanAfterLookupLoss(t *testing.T) {
	c := config.Default()
	c.MaxAuditRecords = 1
	var revisions []int
	e, err := NewWithSink(c, Sink{OnPlan: func(p ContainmentPlan) {
		if p.TargetRef == "a" {
			revisions = append(revisions, p.Revision)
		}
	}})
	if err != nil {
		t.Fatal(err)
	}
	feed(t, e, input(event.Violation, "a", 0), input(event.Violation, "a", 1), input(event.Violation, "b", 2), input(event.Violation, "a", 3))
	if len(revisions) != 3 || revisions[2] <= revisions[1] || !e.Snapshot().Findings[0].IncompleteEvidence {
		t.Fatal(revisions)
	}
}
