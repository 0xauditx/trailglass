package gateway

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net/http"
	"time"

	"github.com/0xauditx/trailglass/internal/config"
	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/event"
	"github.com/0xauditx/trailglass/internal/live"
	"github.com/0xauditx/trailglass/internal/state"
	"github.com/0xauditx/trailglass/internal/store"
)

func validSkipReason(reason string) bool {
	switch reason {
	case "", "head", "upgrade", "no_body", "sse", "byte_only", "non_json", "unsupported_encoding", "global_budget_exceeded", "other":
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
	data, err := io.ReadAll(body)
	if err != nil || !config.ValidJSONFields(data) {
		s.respond(w, invalid)
		return
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	var v live.ResponseFacts
	if d.Decode(&v) != nil || d.Decode(new(any)) != io.EOF || v.Tenant != "" && v.Tenant != s.tenant ||
		v.CredentialRef != "" && (!s.credentialHeaders || !enforce.ValidCredentialRef(v.CredentialRef)) ||
		!event.ValidRef(v.RequestID) || (v.SessionRef == "" && v.CredentialRef == "" && v.NetworkRef == "" && v.FingerprintRef == "") || v.Status < 100 || v.Status > 599 || v.RecordCount < 0 || v.SensitiveKeyHits < 0 ||
		v.BytesObserved < 0 || !(v.SensitiveFieldDensity >= 0 && v.SensitiveFieldDensity <= 1) || !validSkipReason(v.SkippedReason) ||
		v.TrustedViolation && !event.ValidRef(v.PolicyViolationRef) {
		s.respond(w, invalid)
		return
	}
	for _, ref := range []string{v.SessionRef, v.FingerprintRef, v.ActorRef, v.NetworkRef, v.WorkloadClass, v.RouteGroup, v.PolicyViolationRef} {
		if ref != "" && !event.ValidRef(ref) {
			s.respond(w, invalid)
			return
		}
	}
	// Only measurements participate in idempotency. Normalize signed zero.
	if v.SensitiveFieldDensity == 0 {
		v.SensitiveFieldDensity = 0
	}
	var measurements live.ResponseFacts
	copyMeasurements(&measurements, v)
	canonical, err := json.Marshal(measurements)
	if err != nil {
		s.respond(w, invalid)
		return
	}
	digest := sha256.Sum256(canonical)
	k := state.Key{Tenant: s.tenant, ID: v.RequestID}
	pending, result := s.claim(k, digest)
	if result != accepted {
		if result == settling {
			w.Header().Set("Retry-After", "1")
		}
		s.respond(w, result)
		return
	}
	f := pending.facts
	copyMeasurements(&f, v)
	f.ObservedAt = time.Now().UTC()
	outcome := s.coord.ObserveGateway(pending.admission, f, pending.retry)
	s.respond(w, s.complete(k, pending, outcome))
}

func copyMeasurements(f *live.ResponseFacts, v live.ResponseFacts) {
	f.Status = v.Status
	f.RecordCount, f.BytesObserved = v.RecordCount, v.BytesObserved
	f.SensitiveKeyHits, f.SensitiveFieldDensity = v.SensitiveKeyHits, v.SensitiveFieldDensity
	f.Truncated, f.SkippedReason = v.Truncated, v.SkippedReason
	f.PolicyViolationRef, f.TrustedViolation = v.PolicyViolationRef, v.TrustedViolation
}

func (s *Server) claim(k state.Key, digest [sha256.Size]byte) (pendingRequest, observationResult) {
	s.pendingMu.Lock()
	defer s.pendingMu.Unlock()
	s.advance(time.Now())
	if s.settling[k] {
		return pendingRequest{}, settling
	}
	if t, ok := s.recentTerminal.Peek(k); ok {
		if t.expired {
			return pendingRequest{}, expired
		}
		if digest != t.digest {
			return pendingRequest{}, conflict
		}
		return pendingRequest{}, duplicate
	}
	p, ok := s.pending.Peek(k)
	if !ok {
		return p, unmatched
	}
	if p.retry && digest != p.digest {
		return pendingRequest{}, conflict
	}
	p.digest = digest
	// While the owner is outside the lock, the sweeper must not expire
	// this entry or make its slot available to another admission.
	s.pending.Delete(k)
	s.settling[k] = true
	return p, accepted
}

func (s *Server) complete(k state.Key, p pendingRequest, outcome store.SettlementOutcome) observationResult {
	s.pendingMu.Lock()
	defer s.pendingMu.Unlock()
	delete(s.settling, k)
	now := time.Now()
	s.recentTerminal.Advance(now)
	switch outcome {
	case store.SettlementError:
		p.retry = true
		s.pending.Put(k, p, p.expires)
		return settlementError
	case store.SettlementExpired:
		s.expire(k, p, state.Expired)
		return expired
	}
	s.metrics.pending.Add(-1)
	s.recentTerminal.Put(k, terminal{digest: p.digest}, now.Add(terminalTTL))
	if outcome == store.SettlementAlreadyConsumed && !p.retry {
		return duplicate
	}
	return accepted
}
