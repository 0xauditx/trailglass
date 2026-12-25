// Package evidence correlates authenticated marker references. It never
// transfers a policy violation from one session to another.
package evidence

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"slices"
	"time"

	"github.com/0xauditx/trailglass/internal/config"
	"github.com/0xauditx/trailglass/internal/event"
	"github.com/0xauditx/trailglass/internal/state"
)

const (
	Registered   = "registered"
	Provisional  = "provisional"
	Complete     = "window_complete"
	Contaminated = "contaminated"
	Incomplete   = "incomplete"
	Expired      = "expired"
	Revoked      = "revoked"
	pending      = "pending"
)

// ID hashes a tuple, keeping identifiers stable and delimiter-independent.
func ID(parts ...string) string {
	b, _ := json.Marshal(parts) // []string has no unsupported JSON values
	digest := sha256.Sum256(b)
	return "tg_" + base64.RawURLEncoding.EncodeToString(digest[:])
}

type EvidenceEdge struct {
	EdgeID             string    `json:"edge_id"`
	Revision           int       `json:"revision"`
	TenantRef          string    `json:"tenant_ref"`
	MarkerRef          string    `json:"marker_ref"`
	FromSessionRef     string    `json:"from_session_ref"`
	ToSessionRef       string    `json:"to_session_ref"`
	State              string    `json:"state"`
	UpdatedAt          time.Time `json:"updated_at"`
	EvidenceRefs       []string  `json:"evidence_refs"`
	ReasonCodes        []string  `json:"reason_codes"`
	IncompleteEvidence bool      `json:"incomplete_evidence"`
}

type observation struct {
	generation  uint64
	session, id string
	at          time.Time
}

type Marker struct {
	issuerGeneration       uint64
	State                  string
	IncompleteEvidence     bool
	issuer, issueID        string
	issued, window, expiry time.Time
	obs                    []observation
	edges                  []EvidenceEdge
}

type Graph struct {
	cfg      config.Marker
	degree   int
	store    *state.Store
	markers  *state.Cache[*Marker]
	waiting  *state.Cache[state.Key]
	lost     *state.Cache[struct{}]
	incident map[state.Key][]state.Key
	emit     func(EvidenceEdge)
	warn     func(event.Event, string)
}

func New(c config.Config, s *state.Store, emit func(EvidenceEdge), warn func(event.Event, string)) *Graph {
	g := &Graph{cfg: c.D02, degree: c.MaxEdgesPerSession, store: s, incident: map[state.Key][]state.Key{}, emit: emit, warn: warn}
	g.markers = state.NewCache(c.MaxActiveMarkers, c.MaxTenantShare, g.remove)
	g.lost = state.NewCache(c.MaxActiveMarkers, c.MaxTenantShare, func(k state.Key, _ struct{}, r state.Removal) {
		if r != state.Expired {
			s.ForgetMarker(k, r)
		}
	})
	g.waiting = state.NewCache(c.MaxPendingMarkerObs, c.MaxTenantShare, func(_ state.Key, k state.Key, r state.Removal) {
		if m, ok := g.markers.Get(k); ok && m.State == pending {
			if r != state.Expired {
				s.Loss(k, r)
			}
			g.truncate(k, m)
		}
	})
	return g
}

func (g *Graph) Status(k state.Key) (string, bool) {
	if m, ok := g.markers.Peek(k); ok {
		return m.State, m.IncompleteEvidence
	}
	if _, ok := g.lost.Peek(k); ok {
		return Incomplete, true
	}
	return Expired, false
}

func (g *Graph) Size() (int, int) { return g.markers.Len(), g.waiting.Len() }
func (g *Graph) Advance() {
	now := g.store.Now()
	g.waiting.Advance(now)
	g.markers.Advance(now)
	g.lost.Advance(now)
}

func (g *Graph) remove(k state.Key, m *Marker, r state.Removal) {
	if r != state.Expired {
		g.store.MarkerEvictions++
		g.store.Loss(k, r)
		g.truncate(k, m)
		g.lost.Put(k, struct{}{}, m.expiry)
		return
	}
	if m.State == Provisional {
		g.transition(m, Complete, []string{"observation_window_elapsed"})
	}
	if m.expiry.After(g.store.Now()) {
		g.markers.Put(k, m, m.expiry)
		return
	}
	g.unlink(k, m)
	m.State = Expired
}

func (g *Graph) clearPending(k state.Key, m *Marker) {
	for _, o := range m.obs {
		g.waiting.Delete(waitKey(k, o))
	}
}

func waitKey(k state.Key, o observation) state.Key {
	return state.Key{Tenant: k.Tenant, ID: k.ID + "." + o.session}
}

func (g *Graph) truncate(k state.Key, m *Marker) {
	if m.State == Incomplete || m.State == Contaminated {
		return
	}
	if m.State == pending {
		g.clearPending(k, m)
	}
	m.IncompleteEvidence = true
	g.store.Loss(k, state.Capacity)
	for _, o := range m.obs {
		g.store.MarkSession(state.Key{Tenant: k.Tenant, ID: o.session})
	}
	if m.issuer != "" {
		g.store.MarkSession(state.Key{Tenant: k.Tenant, ID: m.issuer})
	}
	g.transition(m, Incomplete, []string{"incomplete_history"})
	g.unlink(k, m)
	m.obs = nil
	m.edges = nil
}

// SessionLost invalidates incident evidence before the session ID can be reused.
func (g *Graph) SessionLost(session state.Key) {
	for _, k := range append([]state.Key(nil), g.incident[session]...) {
		if m, ok := g.markers.Get(k); ok {
			g.truncate(k, m)
		}
	}
}

func (g *Graph) unlink(k state.Key, m *Marker) {
	for _, e := range m.edges {
		for _, session := range []string{e.FromSessionRef, e.ToSessionRef} {
			sk := state.Key{Tenant: k.Tenant, ID: session}
			links := g.incident[sk]
			for i, key := range links {
				if key == k {
					links = append(links[:i], links[i+1:]...)
					break
				}
			}
			if len(links) == 0 {
				delete(g.incident, sk)
			} else {
				g.incident[sk] = links
			}
		}
	}
}

func (g *Graph) transition(m *Marker, next string, reasons []string) {
	m.State = next
	for i := range m.edges {
		e := &m.edges[i]
		e.Revision++
		e.UpdatedAt = g.store.Now()
		e.State = next
		e.ReasonCodes = reasons
		e.IncompleteEvidence = m.IncompleteEvidence
		if next == Contaminated {
			e.State = Revoked
			g.store.MarkerCorrelationRevocations++
		}
		g.emit(*e)
	}
}

func (g *Graph) Process(e event.Event) {
	if e.SessionRef == "" || !e.Trusted() || (e.Kind != event.Issued && e.Kind != event.Observed) {
		return
	}
	k := state.Key{Tenant: e.TenantRef, ID: e.MarkerRef}
	if _, lost := g.lost.Get(k); lost {
		g.store.MarkSession(state.Key{Tenant: k.Tenant, ID: e.SessionRef})
		return
	}
	m, ok := g.markers.Get(k)
	if !ok {
		issued := e.EventTime
		if e.Kind == event.Observed {
			issued = time.Time{}
		}
		if g.store.MarkerHistoryLost(k.Tenant, issued) {
			g.lost.Put(k, struct{}{}, g.store.Now().Add(g.cfg.Lifetime.Std()))
			g.store.MarkSession(state.Key{Tenant: k.Tenant, ID: e.SessionRef})
			return
		}
		m = &Marker{State: pending, expiry: g.store.Now().Add(g.cfg.Lifetime.Std())}
		if !g.markers.Put(k, m, m.expiry) {
			g.store.MarkSession(state.Key{Tenant: k.Tenant, ID: e.SessionRef})
			return
		}
	}
	if m.State == Contaminated {
		return
	}
	if m.State == Incomplete {
		g.store.MarkSession(state.Key{Tenant: k.Tenant, ID: e.SessionRef})
		return
	}
	if e.Kind == event.Issued {
		if m.State != pending {
			if m.issuer != e.SessionRef {
				g.truncate(k, m)
			}
			return
		}
		g.clearPending(k, m)
		m.issuer = e.SessionRef
		m.issuerGeneration = g.store.SessionGeneration(state.Key{Tenant: k.Tenant, ID: e.SessionRef})
		m.issueID = e.EventID
		m.issued = e.EventTime
		m.expiry = e.EventTime.Add(g.cfg.Lifetime.Std())
		if e.MarkerExpiresAt.Before(m.expiry) {
			m.expiry = *e.MarkerExpiresAt
		}
		if !m.expiry.After(g.store.Now()) {
			g.truncate(k, m)
			return
		}
		m.window = m.issued.Add(g.cfg.ObservationWindow.Std())
		if m.expiry.Before(m.window) {
			m.window = m.expiry
		}
		m.State = Registered
		g.markers.Put(k, m, m.expiry)
		obs := m.obs
		m.obs = nil
		for _, o := range obs {
			g.observe(k, m, o, e)
		}
		g.markers.Advance(g.store.Now())
		return
	}
	o := observation{generation: g.store.SessionGeneration(state.Key{Tenant: k.Tenant, ID: e.SessionRef}), session: e.SessionRef, id: e.EventID, at: e.EventTime}
	if m.State != pending {
		g.observe(k, m, o, e)
		g.markers.Advance(g.store.Now())
		return
	}
	for _, prev := range m.obs {
		if prev.session == o.session {
			return
		}
	}
	if len(m.obs) >= g.cfg.MaxRetainedObs {
		g.truncate(k, m)
		return
	}
	m.obs = append(m.obs, o)
	until := e.ObservedAt.Add(g.cfg.AllowedIngestionLateness.Std())
	if !until.After(g.store.Now()) {
		g.truncate(k, m)
		return
	}
	g.waiting.Put(waitKey(k, o), k, until)
	if m.State == Incomplete {
		g.waiting.Delete(waitKey(k, o))
	}
}

func (g *Graph) observe(k state.Key, m *Marker, o observation, trigger event.Event) {
	if m.State == Contaminated || m.State == Incomplete || m.issuer == o.session {
		return
	}
	for _, prev := range m.obs {
		if prev.session == o.session {
			return
		}
	}
	if o.at.Before(m.issued.Add(-g.cfg.AllowedIngestionLateness.Std())) || !o.at.Before(m.expiry) {
		g.truncate(k, m)
		return
	}
	if len(m.obs) >= g.cfg.AllowedAdditionalSessions {
		// Record the event that invalidated the inference without changing
		// the evidence list on the previous revision.
		for i := range m.edges {
			edge := &m.edges[i]
			edge.EvidenceRefs = append(slices.Clone(edge.EvidenceRefs), o.id)
		}
		g.transition(m, Contaminated, []string{"marker_fanout_exceeded", "possible_cache_contamination"})
		g.unlink(k, m)
		m.edges = nil
		m.obs = nil
		trigger.SessionRef = o.session
		trigger.EventID = o.id
		trigger.EventTime = o.at
		g.warn(trigger, m.issueID)
		return
	}
	a, b := state.Key{Tenant: k.Tenant, ID: m.issuer}, state.Key{Tenant: k.Tenant, ID: o.session}
	m.obs = append(m.obs, o)
	issuerPresent := m.issuerGeneration != 0 && m.issuerGeneration == g.store.SessionGeneration(a)
	observerPresent := o.generation != 0 && o.generation == g.store.SessionGeneration(b)
	if !issuerPresent || !observerPresent || len(g.incident[a]) >= g.degree || len(g.incident[b]) >= g.degree {
		g.truncate(k, m)
		return
	}
	g.incident[a] = append(g.incident[a], k)
	g.incident[b] = append(g.incident[b], k)
	if m.State == Registered {
		m.State = Provisional
		g.markers.Put(k, m, m.window)
	}
	edge := EvidenceEdge{
		EdgeID:         ID("edge", k.Tenant, k.ID, m.issueID, o.session),
		Revision:       1,
		TenantRef:      k.Tenant,
		MarkerRef:      k.ID,
		FromSessionRef: m.issuer,
		ToSessionRef:   o.session,
		State:          m.State,
		UpdatedAt:      g.store.Now(),
		EvidenceRefs:   []string{m.issueID, o.id},
		ReasonCodes:    []string{"trusted_marker_observation"},
	}
	m.edges = append(m.edges, edge)
	g.emit(edge)
}
