package evidence

import (
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/0xauditx/trailglass/internal/config"
	"github.com/0xauditx/trailglass/internal/event"
	"github.com/0xauditx/trailglass/internal/state"
)

var start = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
var key = state.Key{Tenant: "t", ID: "m"}

type fixture struct {
	*Graph
	edges    []EvidenceEdge
	warnings int
	seq      int
}

func setup(c config.Config) *fixture {
	f := &fixture{}
	s := state.New(c, func(k state.Key) { f.SessionLost(k) })
	f.Graph = New(c, s, func(e EvidenceEdge) { f.edges = append(f.edges, e) }, func(event.Event, string) { f.warnings++ })
	f.advance(0)
	return f
}

func (f *fixture) advance(d time.Duration) { f.store.Advance(start.Add(d)); f.Advance() }
func (f *fixture) send(k state.Key, session, kind string) {
	f.seq++
	exp := start.Add(15 * time.Minute)
	v := event.Event{
		TenantRef:  k.Tenant,
		MarkerRef:  k.ID,
		EventID:    strconv.Itoa(f.seq),
		SessionRef: session,
		TrustLevel: "trusted",
		Kind:       kind,
		EventTime:  start,
		ObservedAt: f.store.Now(),
	}
	if kind == event.Issued {
		v.MarkerExpiresAt = &exp
	}
	v.ActorRef = session
	f.store.Accept(v)
	f.Process(v)
}

func (f *fixture) check(t *testing.T, want string) {
	t.Helper()
	if got, inc := f.Status(key); got != want || inc != (want == Incomplete) {
		t.Fatalf("status %s %t, want %s", got, inc, want)
	}
}

func TestContaminationGuard(t *testing.T) {
	f := setup(config.Default())
	f.send(key, "a", event.Issued)
	f.check(t, Registered)
	f.send(key, "a", event.Observed)
	f.send(key, "b", event.Observed)
	f.check(t, Provisional)
	if len(f.edges) != 1 || f.edges[0].FromSessionRef != "a" || f.edges[0].ToSessionRef != "b" || f.edges[0].Revision != 1 {
		t.Fatal("case 1: direction")
	}
	for i := 0; i < 100; i++ {
		f.send(key, "b", event.Observed)
	}
	if len(f.edges) != 1 || f.warnings != 0 {
		t.Fatal("case 2: repeat")
	}
	f.send(key, "c", event.Observed)
	f.check(t, Contaminated)
	if len(f.edges) != 2 ||
		f.edges[1].State != Revoked ||
		f.edges[1].Revision != 2 ||
		f.edges[0].State != Provisional ||
		f.edges[0].EdgeID != f.edges[1].EdgeID ||
		!slices.Equal(f.edges[1].ReasonCodes, []string{"marker_fanout_exceeded", "possible_cache_contamination"}) ||
		f.warnings != 1 ||
		f.store.MarkerCorrelationRevocations != 1 {
		t.Fatal("case 3: revoke")
	}
	f.advance(2 * time.Minute)
	f.send(key, "b", event.Observed)
	f.send(key, "d", event.Observed)
	f.send(key, "a", event.Issued)
	f.check(t, Contaminated)
	if len(f.edges) != 2 || f.warnings != 1 || len(f.incident) != 0 {
		t.Fatal("case 5: restored")
	}
	f.advance(15 * time.Minute)
	f.check(t, Expired)
}

func TestRevokeAllEdges(t *testing.T) {
	c := config.Default()
	c.D02.AllowedAdditionalSessions = 2
	f := setup(c)
	f.send(key, "a", event.Issued)
	for _, s := range []string{"b", "c", "d"} {
		f.send(key, s, event.Observed)
	}
	if len(f.edges) != 4 || f.edges[2].State != Revoked || f.edges[3].State != Revoked || f.store.MarkerCorrelationRevocations != 2 || f.warnings != 1 {
		t.Fatal("fanout")
	}
}

func TestEvictedMarkerAndTenantIsolation(t *testing.T) {
	c := config.Default()
	c.MaxActiveMarkers = 2
	f := setup(c)
	other := state.Key{Tenant: "other", ID: "m"}
	f.send(key, "a", event.Issued)
	f.send(other, "b", event.Observed)
	if len(f.edges) != 0 {
		t.Fatal("case 7: cross-tenant link")
	}
	f.send(key, "b", event.Observed)
	f.send(state.Key{Tenant: "t", ID: "m2"}, "new", event.Issued)
	f.send(key, "b", event.Observed)
	f.check(t, Incomplete)
	if len(f.edges) != 2 || !f.edges[1].IncompleteEvidence || f.store.MarkerEvictions != 1 || !f.store.Incomplete("t") || f.store.Incomplete("other") {
		t.Fatal("case 6: loss")
	}
	f.send(other, "issuer", event.Issued)
	if len(f.edges) != 3 || f.edges[2].FromSessionRef != "issuer" || f.edges[2].TenantRef != "other" {
		t.Fatal("tenant starvation")
	}
}

func TestPendingAndTimeout(t *testing.T) {
	for _, late := range []bool{false, true} {
		f := setup(config.Default())
		f.send(key, "b", event.Observed)
		f.send(key, "b", event.Observed)
		if n, w := f.Size(); n != 1 || w != 1 || len(f.edges) != 0 {
			t.Fatal("pending")
		}
		if late {
			f.advance(11 * time.Second)
		} else {
			f.advance(5 * time.Second)
		}
		f.send(key, "a", event.Issued)
		if _, w := f.Size(); w != 0 {
			t.Fatal("pending leak")
		}
		if late {
			f.check(t, Incomplete)
			if len(f.edges) != 0 {
				t.Fatal("case 8: late reconciliation")
			}
		} else {
			f.check(t, Provisional)
			if len(f.edges) != 1 {
				t.Fatal("case 8: no reconciliation")
			}
		}
	}
}

func TestGraphBounds(t *testing.T) {
	c := config.Default()
	c.MaxEdgesPerSession = 1
	c.MaxPendingMarkerObs = 2
	f := setup(c)
	f.send(key, "a", event.Issued)
	f.send(key, "b", event.Observed)
	second := state.Key{Tenant: "t", ID: "second"}
	f.send(second, "a", event.Issued)
	f.send(second, "c", event.Observed)
	if _, lost := f.Status(second); !lost || len(f.edges) != 1 || !f.store.Incomplete("t") {
		t.Fatal("degree")
	}
	for i := 0; i < 100; i++ {
		f.send(state.Key{Tenant: "t", ID: strconv.Itoa(i)}, "c", event.Observed)
	}
	if _, w := f.Size(); w != 1 {
		t.Fatal("pending capacity")
	}
	f.SessionLost(state.Key{Tenant: "t", ID: "b"})
	f.check(t, Incomplete)
	if len(f.incident) > 0 {
		t.Fatal("links leaked")
	}
	f.advance(time.Hour)
	if n, w := f.Size(); n+w != 0 {
		t.Fatal("expired state")
	}
}

func TestLossBeforeFirstObservation(t *testing.T) {
	c := config.Default()
	c.MaxActiveSessions = 2
	f := setup(c)
	f.send(key, "a", event.Issued)
	f.send(key, "b", event.Observed)
	f.check(t, Incomplete)
	if len(f.edges) != 0 {
		t.Fatal("issuer no longer resident")
	}
	c = config.Default()
	c.MaxActiveMarkers = 2
	f = setup(c)
	for _, id := range []string{"m", "m2", "m3"} {
		f.send(state.Key{Tenant: "t", ID: id}, "a", event.Issued)
	}
	f.send(key, "b", event.Observed)
	f.send(key, "a", event.Issued)
	f.check(t, Incomplete)
	if len(f.edges) != 0 {
		t.Fatal("forgotten marker silently restored")
	}
}

func TestRecreatedIssuerIsNotOriginal(t *testing.T) {
	c := config.Default()
	c.MaxActiveSessions = 4
	f := setup(c)
	f.send(key, "a", event.Issued)
	for _, id := range []string{"other", "b", "a"} {
		f.store.Accept(event.Event{TenantRef: "t", SessionRef: id, ActorRef: id, EventID: id, EventTime: start, ObservedAt: start})
	}
	f.send(key, "b", event.Observed)
	f.check(t, Incomplete)
	if len(f.edges) > 0 {
		t.Fatal("joined across session generations")
	}
}

func TestPendingWarningUsesObservationTime(t *testing.T) {
	f := setup(config.Default())
	var warning event.Event
	f.warn = func(v event.Event, _ string) { warning = v }
	f.send(key, "b", event.Observed)
	f.advance(time.Second)
	v := event.Event{TenantRef: key.Tenant, MarkerRef: key.ID, EventID: "contaminating", SessionRef: "c",
		TrustLevel: "trusted", Kind: event.Observed, EventTime: f.store.Now(), ObservedAt: f.store.Now()}
	f.store.Accept(v)
	f.Process(v)
	f.advance(2 * time.Second)
	f.send(key, "a", event.Issued)
	if warning.EventID != v.EventID || warning.SessionRef != "c" || !warning.EventTime.Equal(v.EventTime) {
		t.Fatal(warning)
	}
}
