package shield

import (
	"encoding/json"
	"net/http"
	"path"
	"time"

	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/live"
)

// Authorize serves terminal decisions directly. An external auth subrequest
// must use a non-2xx status for a decoy so it cannot authorize the real route.
func (e *Edge) Authorize(w http.ResponseWriter, r *http.Request, challengeStatus int, external bool) (live.RequestFacts, bool) {
	f := e.Facts(r)
	if !external && f.RawPath == enforce.VerifyPath && !f.HoneyKeyValid {
		if e.pow.Solve(w, r, f.Tenant, f.ScopeKey(), e.secureOrigin(r)) {
			e.coord.Solved()
		}
		return f, false
	}
	var h enforce.Honey
	if f.IsDecoyRoute {
		var err error
		h, err = e.decoy.Mint(f.Tenant)
		if err != nil {
			w.WriteHeader(500)
			return f, false
		}
		f.IssuedMarkerRef, f.MarkerExpiresAt = h.Ref, h.ExpiresAt
	}
	d := e.coord.Decide(r.Context(), f)
	if external {
		w.Header().Set("X-Trailglass-Decision", d.DecisionID)
		w.Header().Set("X-Trailglass-Action", string(d.Action))
		w.Header().Set("X-Trailglass-Request", f.RequestID)
		if f.SessionRef != "" {
			w.Header().Set("X-Trailglass-Session", f.SessionRef)
		} else {
			w.Header().Set("X-Trailglass-Fingerprint", f.FingerprintRef())
		}
	}
	switch d.Action {
	case enforce.ActionBlock:
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "private, no-store")
		w.WriteHeader(403)
		json.NewEncoder(w).Encode(map[string]string{"error": "forbidden", "decision_id": d.DecisionID})
	case enforce.ActionChallenge:
		e.pow.Challenge(w, r, f.Tenant, f.ScopeKey(), challengeStatus)
	case enforce.ActionDecoyIsolate:
		status := http.StatusOK
		if external {
			status = http.StatusForbidden
		}
		h.WriteStatus(w, path.Clean(f.RawPath), status)
	default:
		return f, true
	}
	return f, false
}

type responseKey struct{}

func (e *Edge) observe(resp *http.Response) error {
	if f, ok := resp.Request.Context().Value(responseKey{}).(live.ResponseFacts); ok {
		f.ObservedAt = time.Now().UTC()
		f.Status = resp.StatusCode
		e.coord.Observe(f)
	}
	return nil
}
