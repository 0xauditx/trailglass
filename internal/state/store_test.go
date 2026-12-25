package state

import (
	"strconv"
	"testing"
	"time"

	"github.com/0xauditx/trailglass/internal/config"
	"github.com/0xauditx/trailglass/internal/event"
)

func TestTenantIsolationAndSaturation(t *testing.T) {
	c := config.Default()
	c.MaxActiveActors = 4
	c.MaxActiveSessions = 4
	c.MaxDedupIDs = 4
	s := New(c, nil)
	now := time.Unix(100, 0).UTC()
	add := func(tenant, id string) bool {
		_, ok := s.Accept(event.Event{EventID: id, TenantRef: tenant, SessionRef: id, ActorRef: id, EventTime: now, ObservedAt: now})
		return ok
	}
	add("b", "1")
	add("b", "2")
	for i := 0; i < 1000; i++ {
		add("a", strconv.Itoa(i))
	}
	if s.Sessions.Len() != 4 ||
		s.Actors.Len() != 4 ||
		s.ids.Len() != 4 ||
		s.ActorEvictions != 998 ||
		s.SessionEvictions != 998 ||
		s.TenantQuotaEvictions != 2994 ||
		!s.Incomplete("a") ||
		s.Incomplete("b") {
		t.Fatal("quota", s.Counters)
	}
	if add("b", "1") || s.DuplicatesDropped != 1 {
		t.Fatal("cross-tenant dedup starvation")
	}
	add("c", "3")
	if s.Sessions.Len() != 4 || !s.Incomplete("c") {
		t.Fatal("global cap")
	}
	if h, ok := s.Sessions.Get(Key{"b", "1"}); !ok || h.IncompleteEvidence {
		t.Fatal("evicted unrelated tenant")
	}
	s.Advance(now.Add(c.ActorTTL.Std()))
	if s.Sessions.Len() != 0 || s.Actors.Len() != 0 || s.ids.Len() != 0 {
		t.Fatal("expiry")
	}
}

func TestHistoryAndClock(t *testing.T) {
	c := config.Default()
	c.MaxEventsPerActor = 3
	s := New(c, nil)
	now := time.Unix(200, 0).UTC()
	v := event.Event{TenantRef: "a", SessionRef: "s", ActorRef: "a", EventTime: now, ObservedAt: now}
	var h *History
	for i := 0; i < 100; i++ {
		v.EventID = strconv.Itoa(i)
		h, _ = s.Accept(v)
	}
	if !h.IncompleteEvidence || cap(h.events) != 3 || h.Recent()[0].ID != "97" || h.Recent()[2].ID != "99" {
		t.Fatal("ring")
	}
	v.EventTime = now.Add(-time.Minute)
	v.ObservedAt = v.EventTime
	v.EventID = "backward"
	s.Accept(v)
	if s.OutOfOrderEvents != 1 || s.LateEvents != 1 || s.Now() != now || s.EventsProcessed != 101 {
		t.Fatal(s.Counters)
	}
}

func TestLRU(t *testing.T) {
	var removed Key
	c := NewCache(3, 1, func(k Key, _ int, r Removal) { removed = k })
	now := time.Unix(0, 0)
	for _, k := range []Key{{"a", "1"}, {"a", "2"}, {"b", "1"}} {
		c.Put(k, 1, now)
	}
	c.Get(Key{"a", "1"})
	c.Put(Key{"a", "3"}, 1, now)
	if removed != (Key{"a", "2"}) {
		t.Fatal("not tenant-local LRU")
	}
}

func TestOptionalIdentitiesNeverShareHistory(t *testing.T) {
	s := New(config.Default(), nil)
	now := time.Unix(10, 0).UTC()
	v := event.Event{TenantRef: "t", EventID: "one", NetworkRef: "network", ObservedAt: now, EventTime: now}
	s.Accept(v)
	s.Accept(v)
	v.EventID, v.ActorRef = "two", "actor"
	s.Accept(v)
	v.EventID, v.ActorRef, v.SessionRef = "three", "", "session"
	h, accepted := s.Accept(v)
	if !accepted || len(h.Recent()) != 1 || s.UnscopableEvents != 2 || s.DuplicatesDropped != 1 || s.Actors.Len() != 1 || s.Sessions.Len() != 1 {
		t.Fatal(s.Counters)
	}
	for _, cache := range []*Cache[*History]{s.Actors, s.Sessions} {
		if _, ok := cache.Peek(Key{Tenant: "t"}); ok {
			t.Fatal("empty key")
		}
	}
}
