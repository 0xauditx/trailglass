package state

import (
	"time"

	"github.com/0xauditx/trailglass/internal/config"
	"github.com/0xauditx/trailglass/internal/event"
)

// RealClock is an adapter for a live caller. Store time only moves via Advance.
type RealClock struct{}

func (RealClock) Now() time.Time { return event.Millis(time.Now()) }

type VirtualClock struct{ now time.Time }

func (v *VirtualClock) Now() time.Time { return v.now }
func (v *VirtualClock) Advance(t time.Time) {
	if t = event.Millis(t); t.After(v.now) {
		v.now = t
	}
}

type Counters struct {
	AuditEvictions               uint64 `json:"audit_evictions"`
	UnscopableEvents             uint64 `json:"unscopable_events"`
	EventsProcessed              uint64 `json:"events_processed"`
	DuplicatesDropped            uint64 `json:"duplicates_dropped"`
	ActorEvictions               uint64 `json:"actor_evictions"`
	SessionEvictions             uint64 `json:"session_evictions"`
	MarkerEvictions              uint64 `json:"marker_evictions"`
	TenantQuotaEvictions         uint64 `json:"tenant_quota_evictions"`
	LateEvents                   uint64 `json:"late_events"`
	OutOfOrderEvents             uint64 `json:"out_of_order_events"`
	MarkerCorrelationRevocations uint64 `json:"marker_correlation_revocations"`
}

type Summary struct {
	ID, Route, Kind, Workload string
	At                        time.Time
	Status                    int
}

type History struct {
	Generation         uint64 // first accepted event in this residency
	events             []Summary
	next               int
	IncompleteEvidence bool
	latest             time.Time
}

func (h *History) Recent() []Summary {
	out := make([]Summary, 0, len(h.events))
	return append(append(out, h.events[h.next:]...), h.events[:h.next]...)
}

func (h *History) add(v Summary, limit int) bool {
	lost := len(h.events) == limit
	if lost {
		h.events[h.next] = v
		h.next = (h.next + 1) % limit
		h.IncompleteEvidence = true
	} else {
		if h.events == nil {
			h.events = make([]Summary, 0, limit)
		}
		h.events = append(h.events, v)
	}
	if v.At.After(h.latest) {
		h.latest = v.At
	}
	return lost
}

type loss struct {
	until        time.Time
	markerCutoff time.Time
}

type Store struct {
	VirtualClock
	Counters
	cfg              config.Config
	Actors, Sessions *Cache[*History]
	ids              *Cache[struct{}]
	// Bounded loss ledger. If saturated, unknown histories fail closed.
	lost           map[string]loss
	saturatedUntil time.Time
}

func New(c config.Config, onSessionLoss func(Key)) *Store {
	s := &Store{cfg: c, lost: map[string]loss{}}
	s.Actors = NewCache(c.MaxActiveActors, c.MaxTenantShare, func(k Key, _ *History, r Removal) {
		if r != Expired {
			s.ActorEvictions++
			s.Loss(k, r)
		}
	})
	s.Sessions = NewCache(c.MaxActiveSessions, c.MaxTenantShare, func(k Key, _ *History, r Removal) {
		if r != Expired {
			s.SessionEvictions++
			s.Loss(k, r)
		}
		if onSessionLoss != nil {
			onSessionLoss(k)
		}
	})
	s.ids = NewCache(c.MaxDedupIDs, c.MaxTenantShare, func(k Key, _ struct{}, r Removal) {
		if r != Expired {
			s.Loss(k, r)
		}
	})
	return s
}

func (s *Store) Loss(k Key, r Removal) {
	if r == Quota {
		s.TenantQuotaEvictions++
	}
	until := s.Now().Add(max(s.cfg.ActorTTL, s.cfg.SessionTTL, s.cfg.D02.Lifetime).Std())
	if _, ok := s.lost[k.Tenant]; !ok && len(s.lost) >= s.cfg.MaxActiveSessions {
		for tenant, t := range s.lost {
			if !t.until.After(s.Now()) {
				delete(s.lost, tenant)
			}
		}
		if len(s.lost) >= s.cfg.MaxActiveSessions {
			s.saturatedUntil = until
			return
		}
	}
	l := s.lost[k.Tenant]
	l.until = until
	s.lost[k.Tenant] = l
}

func (s *Store) Incomplete(tenant string) bool {
	return s.Now().Before(s.lost[tenant].until) || s.Now().Before(s.saturatedUntil)
}

// ForgetMarker records a conservative cutoff when an eviction tombstone
// itself expires under capacity pressure. Older issues cannot be re-registered.
func (s *Store) ForgetMarker(k Key, r Removal) {
	s.Loss(k, r)
	if l, ok := s.lost[k.Tenant]; ok {
		l.markerCutoff = s.Now()
		s.lost[k.Tenant] = l
	}
}

func (s *Store) MarkerHistoryLost(tenant string, issued time.Time) bool {
	cut := s.lost[tenant].markerCutoff
	return s.Now().Before(s.saturatedUntil) || (!cut.IsZero() && s.Now().Before(cut.Add(s.cfg.D02.Lifetime.Std())) && !issued.After(cut))
}

// SessionGeneration distinguishes reuse after expiry or capacity eviction.
func (s *Store) SessionGeneration(k Key) uint64 {
	if h, ok := s.Sessions.Peek(k); ok {
		return h.Generation
	}
	return 0
}

func (s *Store) MarkSession(k Key) {
	s.Loss(k, Capacity)
	if h, ok := s.Sessions.Get(k); ok {
		h.IncompleteEvidence = true
	}
}

func (s *Store) Advance(t time.Time) {
	s.VirtualClock.Advance(t)
	s.ids.Advance(s.Now())
	s.Actors.Advance(s.Now())
	s.Sessions.Advance(s.Now())
}

// Accept expects a normalized event. Late timestamps never move the watermark back.
func (s *Store) Accept(e event.Event) (*History, bool) {
	s.Advance(e.ObservedAt)
	key := Key{e.TenantRef, e.EventID}
	if _, ok := s.ids.Get(key); ok {
		s.DuplicatesDropped++
		return nil, false
	}
	s.ids.Put(key, struct{}{}, s.Now().Add(max(s.cfg.SessionTTL, s.cfg.ActorTTL, s.cfg.D02.Lifetime).Std()))
	s.EventsProcessed++
	historyID := e.SessionRef
	if historyID == "" && e.CredentialRef != "" {
		// A dot cannot occur in a canonical session reference.
		historyID = "credential." + e.CredentialRef
	}
	if historyID == "" {
		s.UnscopableEvents++
	}
	late := s.Now().Sub(e.EventTime) > s.cfg.D02.AllowedIngestionLateness.Std() || s.Now().Sub(e.ObservedAt) > s.cfg.D02.AllowedIngestionLateness.Std()
	if late {
		s.LateEvents++
	}
	v := Summary{e.EventID, e.RouteGroup, e.Kind, e.WorkloadClass, e.EventTime, e.Status}
	backward := e.ObservedAt.Before(s.Now())
	update := func(cache *Cache[*History], id string, ttl config.Duration) *History {
		if id == "" {
			// There is no shared anonymous history.
			return &History{IncompleteEvidence: s.Incomplete(e.TenantRef)}
		}
		k := Key{e.TenantRef, id}
		h, ok := cache.Get(k)
		if !ok {
			h = &History{Generation: s.EventsProcessed, IncompleteEvidence: s.Incomplete(k.Tenant)}
		}
		backward = backward || v.At.Before(h.latest)
		if h.add(v, s.cfg.MaxEventsPerActor) {
			s.Loss(k, Capacity)
		}
		if !cache.Put(k, h, s.Now().Add(ttl.Std())) {
			h.IncompleteEvidence = true
		}
		return h
	}
	a := update(s.Actors, e.ActorRef, s.cfg.ActorTTL)
	h := update(s.Sessions, historyID, s.cfg.SessionTTL)
	if backward {
		s.OutOfOrderEvents++
		a.IncompleteEvidence = true
		h.IncompleteEvidence = true
		s.Loss(key, Capacity)
	}
	h.IncompleteEvidence = h.IncompleteEvidence || a.IncompleteEvidence
	return h, true
}
