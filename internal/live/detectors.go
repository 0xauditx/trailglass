package live

import (
	"cmp"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/0xauditx/trailglass/internal/budget"
	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/engine"
	"github.com/0xauditx/trailglass/internal/event"
	"github.com/0xauditx/trailglass/internal/evidence"
	"github.com/0xauditx/trailglass/internal/history"
	"github.com/0xauditx/trailglass/internal/rules"
	"github.com/0xauditx/trailglass/internal/state"
)

var objectPattern = regexp.MustCompile(`(?i)^([0-9]+|[a-f0-9]{8,}|[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12})$`)

// NormalizePathTemplate returns the innermost object. Explicit templates
// such as /teams/{team}/files/{slug} take precedence over inference.
func NormalizePathTemplate(raw string, custom ...string) (string, string) {
	raw, _, _ = strings.Cut(raw, "?")
	raw, _, _ = strings.Cut(raw, "#")
	parts := strings.Split(path.Clean("/"+raw), "/")
	for _, t := range custom {
		pattern := strings.Split(t, "/")
		if len(pattern) != len(parts) {
			continue
		}
		ok, id := true, ""
		for i, v := range pattern {
			if (strings.HasPrefix(v, "{") && strings.HasSuffix(v, "}")) || strings.HasPrefix(v, ":") {
				id = parts[i]
			} else if v != parts[i] {
				ok = false
				break
			}
		}
		if ok {
			return t, id
		}
	}
	id := ""
	for i, v := range parts {
		if objectPattern.MatchString(v) {
			id = v
			parts[i] = "{id}"
		}
	}
	return strings.Join(parts, "/"), id
}

type sample struct {
	id string
	at time.Time
}

type sweep struct{ objects, denials []sample }

// Maintain most recent occurrence per distinct value, in timestamp order.
func remember(items []sample, id string, now, cut time.Time) []sample {
	items = slices.DeleteFunc(items, func(v sample) bool { return !v.at.After(cut) || v.id == id })
	if id != "" {
		if len(items) == 64 {
			items = slices.Delete(items, 0, 1)
		}
		items = append(items, sample{id, now})
	}
	return items
}

type signal struct {
	reason, ref string
	until       time.Time
}

type worker struct {
	profile  profiler
	paths    *state.Cache[*pathWindow]
	families *state.Cache[*distinct[string]]
	routes   *state.Cache[*routeWindow]
	c        *Coordinator
	engine   *engine.Engine
	sweeps   *state.Cache[*sweep]
	signals  *state.Cache[signal]
	jobs     chan job
	// Engine findings for D01/D03 are emitted synchronously during Process.
	client RequestFacts
}

func (w *worker) finding(f engine.Finding) {
	if f.TenantRef != w.client.Tenant || f.SessionRef != w.client.engineRef() {
		return
	}
	credential := f.SessionRef == ""
	if credential && (f.CredentialRef == "" || f.CredentialRef != w.client.CredentialRef) {
		return
	}
	k := state.Key{Tenant: f.TenantRef, ID: w.client.ScopeKey()}
	ttl := w.c.opt.Engine.D01.Window.Std()
	switch {
	// A trusted violation may restrict the credential locally. It never
	// qualifies as a session finding or creates a session containment plan.
	case engine.Qualified(f) || credential && engine.VerifiedViolation(f):
		ttl = w.c.opt.Engine.PlanTTL.Std()
		if w.c.mode() == enforce.ModeEnforce && (w.client.admittedMode == "" || w.client.admittedMode == enforce.ModeEnforce) {
			w.c.block(w.client.target(), ttl, enforce.Violation)
			return
		}
	case f.Detector == "D01" && f.Kind == enforce.Progression:
		if prev, ok := w.signals.Peek(k); ok && prev.reason == enforce.Violation {
			return
		}
	default:
		return
	}
	until := time.Now().Add(ttl)
	w.signals.Put(k, signal{f.Kind, f.FindingID, until}, until)
}

func (r RequestFacts) target() enforce.Target {
	if r.SessionRef != "" {
		return enforce.Target{Tenant: r.Tenant, Scope: enforce.Session, Ref: r.SessionRef}
	}
	if r.CredentialRef != "" {
		return enforce.Target{Tenant: r.Tenant, Scope: enforce.ScopeCredential, Ref: r.CredentialRef}
	}
	return enforce.Target{Tenant: r.Tenant, Scope: enforce.FingerprintNet, Ref: r.FingerprintRef()}
}

func (r RequestFacts) engineRef() string {
	if r.SessionRef == "" && r.CredentialRef == "" {
		if key := r.ScopeKey(); key != "" {
			return evidence.ID(key)
		}
	}
	return r.SessionRef
}

func (w *worker) process(v event.Event, client RequestFacts) {
	if client.SessionRef == "" {
		v.CredentialRef = client.CredentialRef
	}
	w.client = client
	defer func() { w.client = RequestFacts{} }()
	if err := w.engine.Process(v); err != nil {
		w.c.invalid.Add(1)
	}
}

func baseEvent(tenant, session, id, kind string, now time.Time) event.Event {
	return event.Event{SchemaVersion: "1.0", TenantRef: tenant, SessionRef: session, EventID: evidence.ID(kind, id), Kind: kind, Source: "live", TrustLevel: "verified", EventTime: now, ObservedAt: now}
}

func (w *worker) marker(r RequestFacts, ref string, issued bool, now time.Time) {
	// The marker graph requires session endpoints. Honey submissions still
	// trigger the normal client-scoped decision in decide.
	if !event.ValidRef(ref) || r.SessionRef == "" && r.CredentialRef != "" {
		return
	}
	kind := event.Observed
	if issued {
		kind = event.Issued
	}
	v := baseEvent(r.Tenant, r.engineRef(), evidence.ID(r.RequestID, ref), kind, now)
	v.MarkerRef = ref
	if issued {
		expiry := r.MarkerExpiresAt.UTC()
		v.MarkerExpiresAt = &expiry
	}
	w.process(v, r)
}

func (w *worker) track(tenant, scopeKey, template, id, denial string, now time.Time) *sweep {
	if scopeKey == "" || template == "" || id == "" {
		return nil
	}
	k := state.Key{Tenant: tenant, ID: evidence.ID(scopeKey, template)}
	s, ok := w.sweeps.Get(k)
	if !ok {
		s = new(sweep)
	}
	window := w.c.opt.SweepWindow
	cut := now.Add(-window)
	s.objects = remember(s.objects, evidence.ID(id), now, cut)
	s.denials = remember(s.denials, denial, now, cut)
	w.sweeps.Put(k, s, now.Add(window))
	return s
}

func (w *worker) observe(r ResponseFacts, pack *rules.Snapshot, admittedMode enforce.Mode, settled int64, routeAllowanceID string, now time.Time) {
	if h := w.c.opt.History; h != nil {
		h.Observe(r.RequestID, history.Response{Records: max(0, r.RecordCount), Bytes: max(0, r.BytesObserved), Status: r.Status, Truncated: r.Truncated, Skipped: r.SkippedReason != "" || r.RecordCount < 0 || r.BytesObserved < 0})
	}
	client := RequestFacts{
		pack: pack, admittedMode: admittedMode, routeAllowanceID: routeAllowanceID,
		ExemptionID: r.ExemptionID, ExemptDetectors: r.ExemptDetectors,
		Tenant: r.Tenant, SessionRef: r.SessionRef, CredentialRef: r.CredentialRef,
		JA4: r.ja4, NetworkRef: r.NetworkRef, fingerprint: r.FingerprintRef,
	}
	if r.TrustedViolation && event.ValidRef(r.PolicyViolationRef) {
		v := baseEvent(r.Tenant, client.engineRef(), r.RequestID, event.Violation, now)
		v.PolicyRef = r.PolicyViolationRef
		w.process(v, client)
	}
	if r.Status == 0 {
		return
	}
	// D01 consumes request history. Preserve independently configured D03 tripwires.
	kind := event.Request
	if client.exempts("D01") {
		kind = event.Tripwire
	}
	if r.RouteGroup != "" && (kind == event.Request || slices.Contains(w.c.opt.Engine.D03.Routes, r.RouteGroup)) {
		v := baseEvent(r.Tenant, client.engineRef(), r.RequestID, kind, now)
		v.TrustLevel = "observed"
		v.Method, v.Status, v.RouteGroup, v.WorkloadClass, v.NetworkRef, v.ActorRef = r.Method, r.Status, r.RouteGroup, r.WorkloadClass, r.NetworkRef, r.ActorRef
		if v.Method == "" {
			v.Method = "GET"
		}
		w.process(v, client)
	}
	if r.WorkloadClass == "authorized_batch" || client.ScopeKey() == "" {
		return
	}
	if w.c.exempt(client) {
		return
	}
	cfg := pack.DetectorRules()
	if !client.exempts("D08") && w.pathSweep(client, r.PathHash, r.Status, now, cfg.PathSweep) == enforce.PathSweepBlock {
		w.responseBlock(client, enforce.PathSweepBlock, "")
	}
	metered := !client.exempts("D10") && !(r.mcpControl && cfg.ExfilBudget.BlockScope == "route")
	if metered {
		w.c.budgetResponse(&client, &r, now, pack, &cfg.ExfilBudget)
	}
	if metered && routeAllowanceID == "" {
		w.profile.observe(r, client.ScopeKey(), now, time.Duration(cfg.ExfilBudget.Window), w.c.seed)
		client.RouteTemplate = r.RouteTemplate
		if r.RecordCount > 0 || settled > 0 || r.BytesObserved > 0 {
			reason, signal := w.exfil(client, r.RecordCount, settled, r.BytesObserved, now, cfg.ExfilBudget)
			if ttl, reached := budget.Response(cfg.ExfilBudget, reason, r.Status, w.c.opt.Engine.PlanTTL.Std()); ttl > 0 {
				w.responseBlock(client, reason, signal.Unit)
			} else if reached {
				// This response was delivered. Only a later refusal is a block.
				w.c.budgetReached.Add(1)
				unit := signal.Kind
				if unit == "" {
					unit = signal.Unit
				}
				w.c.budgetDecision(&client, &Decision{
					DecidedAt: now, Mode: admittedMode, DetectorID: "D10",
					Action: enforce.ActionAllow, WouldAction: enforce.ActionAllow,
					BudgetScope: "route", BudgetUnit: string(unit), Outcome: "budget_reached",
				})
			}
		}
	}
	if client.exempts("D05") {
		return
	}
	denial := ""
	if r.Status == 401 || r.Status == 403 {
		denial = evidence.ID(r.RequestID)
	}
	s := w.track(r.Tenant, client.ScopeKey(), cmp.Or(r.mcpBaseRoute, r.RouteTemplate), r.ObjectID, denial, now)
	if s != nil && len(s.objects) > w.c.opt.SweepThreshold && len(s.denials) >= w.c.opt.DenialThreshold {
		w.responseBlock(client, enforce.DeniedSweep, "")
	}
}

func (w *worker) decide(r RequestFacts, now time.Time) Admission {
	var denial budget.Signal
	c := w.c
	r.HeaderMismatch = r.HeaderMismatch || r.ProxyMITMSuspected
	if r.HoneyKeyValid {
		w.marker(r, r.HoneyKeyRef, false, now)
	}
	if r.MarkerValid && !r.exempts("D02") {
		w.marker(r, r.MarkerRef, false, now)
	}
	d := c.base(r)
	if r.IsSimulatedWrite {
		c.apply(&d, r, enforce.SimulatedWrite)
	} else if r.IsDecoyRoute && d.Mode == enforce.ModeChallenge {
		c.apply(&d, r, enforce.HoneyRoute)
	} else if r.HoneyKeyValid {
		d.EvidenceRefs = []string{r.HoneyKeyRef}
		c.apply(&d, r, enforce.HoneySubmit)
	} else if b, ok := c.active(r); ok {
		c.existing(&d, r, b)
	} else if r.IsDecoyRoute {
		c.apply(&d, r, enforce.HoneyRoute)
	} else {
		reason := ""
		var mcpWarning bool
		sig, ok := w.signals.Get(state.Key{Tenant: r.Tenant, ID: r.ScopeKey()})
		if ok && (sig.reason != enforce.Progression || !r.exempts("D01")) {
			reason = sig.reason
			d.EvidenceRefs = []string{sig.ref}
			d.ExpiresAt = sig.until
		}
		if reason != enforce.Violation && r.WorkloadClass != "authorized_batch" && !c.exempt(r) {
			var s *sweep
			if !r.exempts("D05") {
				s = w.track(r.Tenant, r.ScopeKey(), cmp.Or(r.mcpBaseRoute, r.RouteTemplate), r.ObjectID, "", now)
			}
			if s != nil {
				limit := c.opt.SweepThreshold
				switch {
				case len(s.objects) > limit && len(s.denials) >= c.opt.DenialThreshold:
					reason = enforce.DeniedSweep
				case len(s.objects) > limit || r.HeaderMismatch && len(s.objects) > max(2, limit*2/3):
					reason = enforce.Sweep
				}
			}
			reason, denial, mcpWarning = w.behavior(r, now, reason)
		}
		if reason == "" && r.HeaderMismatch && !r.exempts("D07") {
			reason = enforce.Mismatch
		}
		if reason == "" && r.MarkerValid && !r.exempts("D02") {
			reason = "marker_observed"
			d.EvidenceRefs = []string{r.MarkerRef}
		}
		c.apply(&d, r, reason)
		if mcpWarning {
			d.Action, d.WouldAction, d.Outcome = enforce.ActionAllow, enforce.ActionAllow, "warning_only"
		}
		if denial.Unit != "" {
			d.BudgetUnit = string(denial.Unit)
		}
	}
	if d.Action == enforce.ActionDecoyIsolate && r.IssuedMarkerRef != "" {
		d.IssuedMarkerRef = r.IssuedMarkerRef
		w.marker(r, r.IssuedMarkerRef, true, now)
	}
	if r.HeaderMismatch && !r.exempts("D07") && d.DetectorID != "D07" {
		d.ReasonCodes = append(d.ReasonCodes, enforce.Mismatch)
	}
	if h := c.opt.History; h != nil {
		f := r.budgetFacts()
		f.API = r.apiRoute()
		exempt := r.exempts("D10") || r.WorkloadClass == "authorized_batch" || c.exempt(r)
		local := d
		setBudgetOutcome(&local, denial.BudgetDenial)
		h.Admit(r.RequestID, r.target(), r.RouteTemplate, f, exempt, c.ledger.BudgetStore != nil, r.pack, local)
	}
	return Admission{Decision: d, Budget: denial.BudgetDenial}
}

// EffectiveLimits uses the same normalized route and longest prefix as D10.
func EffectiveLimits(rawPath string, budget rules.ExfilBudget) rules.Limits {
	route, _ := NormalizePathTemplate(rawPath)
	return limitsFor(route, budget)
}
