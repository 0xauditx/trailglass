package gateway

import (
	"encoding/json"
	"io"
	"net/http"
	"time"

	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/event"
	"github.com/0xauditx/trailglass/internal/live"
	"github.com/0xauditx/trailglass/internal/state"
)

func validSkipReason(reason string) bool {
	switch reason {
	case "", "head", "upgrade", "no_body", "sse", "non_json", "unsupported_encoding", "global_budget_exceeded", "other":
		return true
	}
	return false
}

func (s *Server) observe(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		w.WriteHeader(405)
		return
	}
	body := http.MaxBytesReader(w, r.Body, event.MaxBytes)
	defer body.Close()
	d := json.NewDecoder(body)
	d.DisallowUnknownFields()
	var v live.ResponseFacts
	if d.Decode(&v) != nil || d.Decode(new(any)) != io.EOF || v.Tenant != "" && v.Tenant != s.tenant ||
		v.CredentialRef != "" && (!s.credentialHeaders || !enforce.ValidCredentialRef(v.CredentialRef)) ||
		!event.ValidRef(v.RequestID) || (v.SessionRef == "" && v.CredentialRef == "" && v.NetworkRef == "" && v.FingerprintRef == "") || v.Status < 100 || v.Status > 599 || v.RecordCount < 0 || v.SensitiveKeyHits < 0 ||
		v.BytesObserved < 0 || !(v.SensitiveFieldDensity >= 0 && v.SensitiveFieldDensity <= 1) || !validSkipReason(v.SkippedReason) ||
		v.TrustedViolation && !event.ValidRef(v.PolicyViolationRef) {
		w.WriteHeader(400)
		return
	}
	for _, ref := range []string{v.SessionRef, v.FingerprintRef, v.ActorRef, v.NetworkRef, v.WorkloadClass, v.RouteGroup, v.PolicyViolationRef} {
		if ref != "" && !event.ValidRef(ref) {
			w.WriteHeader(400)
			return
		}
	}
	v.Tenant = s.tenant
	v.ObservedAt = time.Now().UTC()
	// Only settle reservations created by this gateway, once per request.
	k := state.Key{Tenant: s.tenant, ID: v.RequestID}
	s.pendingMu.Lock()
	s.pending.Advance(v.ObservedAt)
	pending, ok := s.pending.Get(k)
	if ok {
		s.pending.Delete(k)
	}
	s.pendingMu.Unlock()
	if ok {
		f := &pending.facts
		f.Status, f.ObservedAt = v.Status, v.ObservedAt
		f.RecordCount, f.BytesObserved = v.RecordCount, v.BytesObserved
		f.SensitiveKeyHits, f.SensitiveFieldDensity = v.SensitiveKeyHits, v.SensitiveFieldDensity
		f.Truncated, f.SkippedReason = v.Truncated, v.SkippedReason
		f.PolicyViolationRef, f.TrustedViolation = v.PolicyViolationRef, v.TrustedViolation
		s.coord.ObserveAdmission(pending.admission, pending.facts)
	} else {
		s.coord.Observe(v)
	}
	w.WriteHeader(202)
}
