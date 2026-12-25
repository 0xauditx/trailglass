package replay

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/0xauditx/trailglass/internal/config"
	"github.com/0xauditx/trailglass/internal/event"
)

func TestDeterministicReplay(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	exp := base.Add(10 * time.Minute)
	var stream []event.Event
	for i, k := range []string{event.Issued, event.Observed, event.Violation, event.Observed} {
		at := base.Add(time.Duration(i) * time.Second)
		v := event.Event{
			SchemaVersion: "1.0",
			TenantRef:     "t",
			EventID:       fmt.Sprint(i),
			ActorRef:      "a",
			SessionRef:    []string{"a", "b", "b", "c"}[i],
			NetworkRef:    "nat",
			Source:        "local",
			TrustLevel:    "verified",
			Kind:          k,
			ObservedAt:    at,
			EventTime:     at,
			Sequence:      uint64(i),
		}
		if k == event.Violation {
			v.PolicyRef = "rule"
		} else {
			v.MarkerRef = "marker"
		}
		if k == event.Issued {
			v.MarkerExpiresAt = &exp
		}
		if i == 3 {
			v.ObservedAt = base.Add(70 * time.Second)
		}
		stream = append(stream, v)
	}
	c := config.Default()
	a, err := Run(c, stream, time.Time{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	slices.Reverse(stream)
	b, err := Run(c, stream, time.Time{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	x, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	y, err := json.Marshal(b)
	if err != nil || !bytes.Equal(x, y) || len(a.Findings) != 5 || len(a.Edges) != 3 || len(a.Plans) != 3 || len(a.Reports) != 3 {
		t.Fatal("nondeterministic or missing revisions", err)
	}
	stream[0].EventID = "" // malformed future event must not affect a prefix
	for _, sec := range []int{1, 60} {
		r, err := Run(c, stream, base.Add(time.Duration(sec)*time.Second), nil)
		if err != nil || r.Reports[0].AffectedSessions > 2 || r.Counters.MarkerCorrelationRevocations != 0 {
			t.Fatal("future input", err)
		}
		if sec == 1 && (len(r.Plans) > 0 || len(r.Edges) != 1 || r.Edges[0].State != "provisional") {
			t.Fatal("early decision")
		}
		if sec == 60 && (len(r.Plans) != 2 || len(r.Edges) != 2 || r.Edges[1].State != "window_complete") {
			t.Fatal("virtual clock")
		}
	}
	if _, err := Run(c, stream, time.Time{}, nil); err == nil {
		t.Fatal("invalid event")
	}
}

func TestDuplicateCannotExpandNetworkScope(t *testing.T) {
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	v := event.Event{
		SchemaVersion: "1.0", TenantRef: "tenant", EventID: "e", ActorRef: "actor", SessionRef: "s",
		NetworkRef: "shared", Source: "local", TrustLevel: "trusted", Kind: event.Violation,
		ObservedAt: at, EventTime: at, PolicyRef: "rule",
	}
	duplicate := v
	duplicate.SessionRef = "different"
	duplicate.ObservedAt = at.Add(time.Second)
	r, err := Run(config.Default(), []event.Event{duplicate, v}, time.Time{}, nil)
	if err != nil || r.Counters.DuplicatesDropped != 1 || r.Reports[0].AffectedSessions != 1 {
		t.Fatal("duplicate in network population", r.Reports, err)
	}
}

func TestReportsSurviveAuditEviction(t *testing.T) {
	c := config.Default()
	c.MaxAuditRecords = 1
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var events []event.Event
	for i, session := range []string{"", "a", "a", "b", "b", "a", "", "c"} {
		at := base.Add(time.Duration(i) * time.Second)
		v := event.Event{SchemaVersion: "1.0", TenantRef: "t", EventID: fmt.Sprint(i), SessionRef: session,
			NetworkRef: "shared", Source: "local", TrustLevel: "trusted", ObservedAt: at, EventTime: at, Kind: event.Violation, PolicyRef: "policy"}
		if i == 2 || i == 4 || i == 6 || i == 7 {
			v.Kind, v.Method, v.RouteGroup, v.Status = event.Request, "GET", "home", 200
			v.PolicyRef = ""
		}
		if i == 7 {
			v.NetworkRef = ""
		}
		events = append(events, v)
	}
	events = append(events, events[0])
	r, err := Run(c, events, time.Time{}, nil)
	if err != nil || len(r.Plans) != 1 || len(r.Findings) != 1 || r.Counters.AuditEvictions == 0 || r.Counters.UnscopableEvents != 2 {
		t.Fatal(r, err)
	}
	for i, report := range r.Reports {
		if report.ObservedSessions != 3 || report.IdentifiableSessions != []int{2, 3, 3}[i] || report.AffectedSessions != 2 ||
			report.UnknownAffected != 2 || report.UnscopableEvents != 2 || report.IncompleteEvidenceCount != 3 ||
			report.WithdrawnPlans != 0 || report.EvaluationMode != "historical" || report.FirstDecisionMs == nil || *report.FirstDecisionMs != 1000 ||
			report.SimulatedRequestsAfterDecision != 2 || !report.DryRun || !report.RequiresApproval {
			t.Fatal(report)
		}
	}
}
