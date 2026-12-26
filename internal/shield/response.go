package shield

import (
	"net/http"
	"time"

	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/inspect"
	"github.com/0xauditx/trailglass/internal/live"
	"github.com/0xauditx/trailglass/internal/rules"
)

// Authorize serves terminal decisions directly. An external auth subrequest
// must use a non-2xx status for a decoy so it cannot authorize the real route.
func (e *Edge) Authorize(w http.ResponseWriter, r *http.Request, challengeStatus int, external bool) (live.RequestFacts, bool) {
	f, allowed, _ := e.AuthorizeWithRules(w, r, challengeStatus, external)
	return f, allowed
}

// AuthorizeWithRules returns the exact snapshot used for admission so a
// response arriving after a reload still uses the same policy.
func (e *Edge) AuthorizeWithRules(w http.ResponseWriter, r *http.Request, challengeStatus int, external bool) (live.RequestFacts, bool, *rules.Snapshot) {
	pack := e.active.Load()
	f, allowed := e.authorize(w, r, challengeStatus, external, pack)
	return f, allowed, pack.snapshot
}

func (e *Edge) authorize(w http.ResponseWriter, r *http.Request, challengeStatus int, external bool, pack *edgeRules) (live.RequestFacts, bool) {
	f, route := e.facts(r, pack)
	if f.PinRules(pack.snapshot) {
		// The edge and coordinator publish separately. Only a mismatched
		// overflow classification needs to revisit the replayable prefix.
		hints := inspect.InspectRequestWithOptions(r, e.cfg.requestOptions(), pack.snapshot.MatchMCPTool)
		f.MCPOverflowBlocked, f.MCPOverflowSensitive = hints.MCPOverflowBlocked, hints.MCPOverflowSensitive
	}
	if !external && f.RawPath == enforce.VerifyPath && !f.HoneyKeyValid {
		if e.pow.Solve(w, r, f.Tenant, f.ScopeKey(), e.secureOrigin(r)) {
			e.coord.Solved()
		}
		return f, false
	}
	var h enforce.Honey
	if f.IsDecoyRoute {
		var err error
		h, err = pack.decoy.Mint(f.Tenant)
		if err != nil {
			w.WriteHeader(500)
			return f, false
		}
		f.IssuedMarkerRef, f.MarkerExpiresAt = h.Ref, h.ExpiresAt
	}
	d := e.coord.Decide(r.Context(), f)
	f.ReservedCost, f.BudgetRouteKey, f.BudgetWindow = d.ReservedCost, d.BudgetRouteKey, d.BudgetWindow
	if external {
		w.Header().Set("X-Trailglass-Decision", d.DecisionID)
		w.Header().Set("X-Trailglass-Action", string(d.Action))
		w.Header().Set("X-Trailglass-Request", f.RequestID)
		if f.SessionRef != "" {
			w.Header().Set("X-Trailglass-Session", f.SessionRef)
		} else if f.CredentialRef != "" {
			w.Header().Set("X-Trailglass-Credential", f.CredentialRef)
		} else {
			w.Header().Set("X-Trailglass-Fingerprint", f.FingerprintRef())
		}
	}
	switch d.Action {
	case enforce.ActionBlock:
		enforce.WriteBlock(w, r, d.DecisionID)
	case enforce.ActionChallenge:
		e.pow.Challenge(w, r, f.Tenant, f.ScopeKey(), challengeStatus)
	case enforce.ActionDecoyIsolate:
		h.WriteRoute(w, route, external)
	default:
		return f, true
	}
	return f, false
}

type responseKey struct{}

type responseTicket struct {
	facts live.ResponseFacts
	pack  *rules.Snapshot
}

func (e *Edge) observe(resp *http.Response) error {
	if ticket, ok := resp.Request.Context().Value(responseKey{}).(responseTicket); ok {
		f := ticket.facts
		cfg := ticket.pack.Behaviors().ExfilBudget
		inspect.WrapBody(resp, inspect.Options{CollectionKeys: cfg.CollectionKeys, SensitiveKeys: cfg.SensitiveKeys, Limiter: e.cfg.InspectLimiter}, func(sum inspect.Summary) {
			f.ObservedAt = time.Now().UTC()
			f.Status = resp.StatusCode
			f.BytesObserved = sum.BytesObserved
			f.RecordCount, f.SensitiveKeyHits = sum.RecordCount, sum.SensitiveKeyHits
			f.SensitiveFieldDensity = sum.SensitiveFieldDensity
			f.Truncated, f.SkippedReason = sum.Truncated, sum.SkippedReason
			e.coord.ObserveWithRules(f, ticket.pack)
		})
	}
	return nil
}
