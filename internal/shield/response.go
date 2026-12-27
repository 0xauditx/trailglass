package shield

import (
	"mime"
	"net/http"
	"strconv"
	"strings"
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
	f, allowed, a := e.AuthorizeAdmission(w, r, challengeStatus, external)
	if a.HasLease() {
		d := a.LegacyDecision()
		f.ReservedCost, f.BudgetRouteKey, f.BudgetWindow = d.ReservedCost, d.BudgetRouteKey, d.BudgetWindow
	}
	return f, allowed, a.Rules()
}

// AuthorizeAdmission preserves the exact admission through response inspection.
func (e *Edge) AuthorizeAdmission(w http.ResponseWriter, r *http.Request, challengeStatus int, external bool) (live.RequestFacts, bool, live.Admission) {
	pack := e.active.Load()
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
		return f, false, live.Admission{}
	}
	var h enforce.Honey
	if f.IsDecoyRoute {
		var err error
		h, err = pack.decoy.Mint(f.Tenant)
		if err != nil {
			w.WriteHeader(500)
			return f, false, live.Admission{}
		}
		f.IssuedMarkerRef, f.MarkerExpiresAt = h.Ref, h.ExpiresAt
	}
	a := e.coord.Admit(r.Context(), f)
	d := a.Decision
	if external {
		w.Header().Set("X-Trailglass-Decision", d.DecisionID)
		w.Header().Set("X-Trailglass-Action", string(d.Action))
		w.Header().Set("X-Trailglass-Request", f.RequestID)
	}
	if d.Action == enforce.ActionBlock && a.Budget.Kind != "" {
		enforce.WriteBudgetExceeded(w, d.DecisionID, a.Budget.Scope, string(a.Budget.Kind), int(a.Budget.RetryAfter/time.Second))
		return f, false, a
	}
	if external {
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
		return f, true, a
	}
	return f, false, a
}

type responseKey struct{}

type responseTicket struct {
	facts     live.ResponseFacts
	admission live.Admission
}

func (e *Edge) observe(resp *http.Response) error {
	if ticket, ok := resp.Request.Context().Value(responseKey{}).(responseTicket); ok {
		f := ticket.facts
		cfg := ticket.admission.Rules().Behaviors().ExfilBudget
		inspect.WrapBody(resp, inspect.Options{CollectionKeys: cfg.CollectionKeys, SensitiveKeys: cfg.SensitiveKeys, Limiter: e.cfg.InspectLimiter}, func(sum inspect.Summary) {
			f.ObservedAt = time.Now().UTC()
			f.Status = resp.StatusCode
			f.BytesObserved = sum.BytesObserved
			f.RecordCount, f.SensitiveKeyHits = sum.RecordCount, sum.SensitiveKeyHits
			f.SensitiveFieldDensity = sum.SensitiveFieldDensity
			f.Truncated, f.SkippedReason = sum.Truncated, sum.SkippedReason
			e.coord.ObserveAdmission(ticket.admission, f)
		})
	}
	return nil
}

// Wildcards alone are not a signal of interactive navigation. Treat a
// tie with explicit JSON (including vendor JSON) as an API request.
func prefersHTML(r *http.Request) bool {
	if r.Method != http.MethodGet {
		return false
	}
	var html, json float64
	for _, line := range r.Header.Values("Accept") {
		for part := range strings.SplitSeq(line, ",") {
			media, params, err := mime.ParseMediaType(part)
			if err != nil {
				continue
			}
			q := 1.0
			if value, ok := params["q"]; ok {
				q, err = strconv.ParseFloat(value, 64)
				if err != nil || !(q > 0 && q <= 1) {
					continue
				}
			}
			switch {
			case media == "text/html":
				html = max(html, q)
			case media == "application/json" || strings.HasSuffix(media, "+json"):
				json = max(json, q)
			}
		}
	}
	return html > json
}
