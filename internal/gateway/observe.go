package gateway

import (
	"encoding/json"
	"io"
	"net/http"
	"time"

	"github.com/0xauditx/trailglass/internal/event"
	"github.com/0xauditx/trailglass/internal/live"
)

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
		!event.ValidRef(v.RequestID) || (v.SessionRef == "" && v.NetworkRef == "" && v.FingerprintRef == "") || v.Status < 100 || v.Status > 599 ||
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
	s.coord.Observe(v)
	w.WriteHeader(202)
}
