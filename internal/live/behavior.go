package live

import (
	"context"
	"strings"
	"time"

	"github.com/0xauditx/trailglass/internal/budget"
	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/evidence"
	"github.com/0xauditx/trailglass/internal/rules"
	"github.com/0xauditx/trailglass/internal/state"
)

type distinct[T comparable] = budget.Distinct[T]
type volume = budget.Volume
type routeWindow = budget.RouteWindow

type pathWindow struct {
	paths  distinct[uint64]
	errors volume
}
type mcpWindow struct {
	toolCalls, sensitiveCalls, enumCalls, resourceReads volume
}

func (w *worker) initWindows(limit int, share float64) {
	w.paths = state.NewCache(limit, share, func(state.Key, *pathWindow, state.Removal) {})
	w.families = state.NewCache(limit, share, func(state.Key, *distinct[string], state.Removal) {})
	w.routes = state.NewCache(limit, share, func(state.Key, *routeWindow, state.Removal) {})
	w.c.mcp[w] = state.NewCache(limit, share, func(state.Key, *mcpWindow, state.Removal) {})
}

// MCPUsage represents a single RPC envelope or its sliding-window totals.
type MCPUsage struct {
	BatchSize                                           int
	BlockedTool                                         bool
	ToolCalls, SensitiveCalls, EnumCalls, ResourceReads int64
}

func (r RequestFacts) MCPUsage(g rules.MCPGuard) MCPUsage {
	blocked, sensitive := r.MCPOverflowBlocked, r.MCPOverflowSensitive
	for i, name := range r.MCPToolNames {
		deny, match := g.MatchTool(name)
		blocked = blocked || deny
		if match {
			n := 1
			if i < len(r.MCPToolCounts) {
				n = r.MCPToolCounts[i]
			}
			sensitive += n
		}
	}
	return MCPUsage{
		BatchSize: r.MCPBatchSize, BlockedTool: blocked, ToolCalls: int64(r.MCPToolCalls),
		SensitiveCalls: int64(sensitive), EnumCalls: int64(r.MCPEnumCalls), ResourceReads: int64(r.MCPResourceReads),
	}
}

func (u MCPUsage) Reason(g rules.MCPGuard) string {
	switch {
	case u.BatchSize > 2*g.MaxBatchSize:
		return enforce.MCPBatchBlock
	case u.BlockedTool || u.ToolCalls >= int64(g.BlockToolCalls) ||
		u.SensitiveCalls >= int64(g.SensitiveToolBlockCalls) || u.ResourceReads >= int64(g.BlockResourceReads):
		return enforce.MCPToolBudgetBlock
	case u.BatchSize > g.MaxBatchSize || u.ToolCalls >= int64(g.ChallengeToolCalls) ||
		u.EnumCalls >= int64(g.ChallengeEnumCalls) || u.ResourceReads >= int64(g.ChallengeResourceReads):
		return enforce.MCPAbuseChallenge
	}
	return ""
}

// MCPAdvisory applies only to D11 soft limits on detected MCP requests.
func (r RequestFacts) MCPAdvisory(reason string, e rules.ExfilBudget) bool {
	return r.MCPDetected && reason == enforce.MCPAbuseChallenge && e.APIWarning == "observe"
}

func (w *worker) mcpGuard(r RequestFacts, now time.Time, g rules.MCPGuard) string {
	if !r.MCPDetected {
		return ""
	}
	usage := r.MCPUsage(g)
	if usage.ToolCalls == 0 && usage.EnumCalls == 0 && usage.ResourceReads == 0 {
		return usage.Reason(g)
	}
	// Keep the original fingerprint budget even if the transport ID changes.
	// Meter the same increments independently, never summing the two windows.
	keys := [2]string{r.ScopeKey()}
	if r.SessionRef == "" && r.CredentialRef == "" && r.MCPSessionRef != "" {
		keys[1] = "mcp." + r.MCPSessionRef
	}
	sensitive := int(usage.SensitiveCalls)
	for _, id := range keys {
		if id == "" {
			continue
		}
		k := state.Key{Tenant: r.Tenant, ID: id}
		cache := w.c.mcp[w]
		v, ok := cache.Get(k)
		if !ok {
			v = new(mcpWindow)
		}
		window := time.Duration(g.Window)
		cut := now.Add(-window)
		usage.ToolCalls = max(usage.ToolCalls, v.toolCalls.Count(r.MCPToolCalls, g.BlockToolCalls, now, cut))
		usage.SensitiveCalls = max(usage.SensitiveCalls, v.sensitiveCalls.Count(sensitive, g.SensitiveToolBlockCalls, now, cut))
		usage.EnumCalls = max(usage.EnumCalls, v.enumCalls.Count(r.MCPEnumCalls, g.ChallengeEnumCalls, now, cut))
		usage.ResourceReads = max(usage.ResourceReads, v.resourceReads.Count(r.MCPResourceReads, g.BlockResourceReads, now, cut))
		cache.Put(k, v, now.Add(window))
	}
	return usage.Reason(g)
}

func (w *worker) pathSweep(r RequestFacts, hash uint64, status int, now time.Time, p rules.PathSweep) string {
	k := state.Key{Tenant: r.Tenant, ID: r.ScopeKey()}
	if k.ID == "" {
		return ""
	}
	v, ok := w.paths.Get(k)
	if !ok {
		if hash == 0 {
			return ""
		}
		v = new(pathWindow)
	}
	window := time.Duration(p.Window)
	cut := now.Add(-window)
	paths := v.paths.Track(hash, now, cut, p.MaxTrackedPathsPerScope)
	n := 0
	switch status {
	case 400, 401, 403, 404, 405, 500:
		n = 1
	case 429:
		if !p.Discount429 {
			n = 1
		}
	}
	errors := v.errors.Count(n, p.BlockErrors, now, cut)
	w.paths.Put(k, v, now.Add(window))
	switch {
	case paths >= p.BlockPaths && errors >= int64(p.BlockErrors):
		return enforce.PathSweepBlock
	case paths >= p.ChallengePaths && errors >= int64(p.ChallengeErrors):
		return enforce.PathSweepChallenge
	}
	return ""
}

func (w *worker) tools(r RequestFacts, now time.Time, m rules.MultiToolchain) bool {
	// Preserve the shared-network detector for legacy traffic. Credential
	// clients have an independent tool history even when their IP changes.
	key := r.NetworkRef
	if r.SessionRef == "" && r.CredentialRef != "" {
		key = r.ScopeKey()
	}
	if key == "" || r.ToolFamily == "" {
		return false
	}
	k := state.Key{Tenant: r.Tenant, ID: key}
	families, ok := w.families.Get(k)
	if !ok {
		families = new(distinct[string])
	}
	window := time.Duration(m.Window)
	families.Track(r.ToolFamily, now, now.Add(-window), 64)
	w.families.Put(k, families, now.Add(window))
	var browser, scannerOrAgent bool
	nonBrowserCount := 0
	for family := range families.Keys() {
		if strings.HasPrefix(family, "browser_") {
			browser = true
			continue
		}
		nonBrowserCount++
		if strings.HasPrefix(family, "scanner_") || strings.HasPrefix(family, "agent_") {
			scannerOrAgent = true
		}
	}
	return m.ScannerPlusBrowserChallenge && scannerOrAgent && (browser || nonBrowserCount >= 2) ||
		m.RequireNonBrowserFamily && nonBrowserCount >= m.MinDistinctFamilies
}

// EffectiveLimitsForRoute returns the matching override prefix (empty for
// defaults) and effective limits for an already normalized route.
func EffectiveLimitsForRoute(route string, e rules.ExfilBudget) (string, rules.Limits) {
	return budget.EffectiveLimitsForRoute(route, e)
}

func limitsFor(route string, e rules.ExfilBudget) rules.Limits {
	_, l := EffectiveLimitsForRoute(route, e)
	return l
}

func (r RequestFacts) budgetFacts() budget.Facts {
	export := r.MCPDetected && (r.MCPToolCalls > 0 || r.MCPResourceReads > 0)
	return budget.Facts{
		Method: r.Method, PaginationStep: r.PaginationStep, PageSize: r.PageSize, BrowserNavigation: r.BrowserNavigation,
		Eligible: r.IsChallengeEligible, PoWPassed: r.PoWPassed, GraphQLIntrospection: r.GraphQLIntrospection, GraphQLAliases: r.GraphQLAliases,
		MCPExport: export, MCPNonExport: r.MCPDetected && !export, MCPControl: r.mcpControl,
	}
}

func (r RequestFacts) apiRoute() bool {
	if r.MCPDetected {
		return false // MCP eligibility is recorded separately from REST and GraphQL.
	}
	return strings.HasPrefix(r.RouteGroup, "api_") || strings.HasPrefix(r.RouteTemplate, "/api/") || strings.Contains(strings.ToLower(r.RouteTemplate), "graphql") || r.PaginationStep != "" || r.GraphQLRoute
}

func (r RequestFacts) GraphQLReason(e rules.ExfilBudget) string {
	return r.budgetFacts().GraphQLReason(e)
}

func (w *worker) exfil(r RequestFacts, records int, used, observed int64, now time.Time, e rules.ExfilBudget) (string, budget.Signal) {
	f := r.budgetFacts()
	if r.ScopeKey() == "" || r.RouteTemplate == "" {
		return f.GraphQLReason(e), budget.Signal{}
	}
	l := limitsFor(r.RouteTemplate, e)
	k := state.Key{Tenant: r.Tenant, ID: evidence.ID(r.ScopeKey(), r.RouteTemplate)}
	return budget.Evaluate(w.routes, k, f, l, e, now, records, used, observed)
}

// The final result marks a standalone D11 warning. A simultaneous D10
// warning must not suppress an otherwise applicable challenge.
func (w *worker) behavior(r RequestFacts, now time.Time, prior string) (string, budget.Signal, bool) {
	var denial budget.Signal
	b := r.pack.DetectorRules()
	var paths, api, mcp string
	if !r.exempts("D08") {
		paths = w.pathSweep(r, r.PathHash, 0, now, b.PathSweep)
	}
	tools := !r.exempts("D09") && w.tools(r, now, b.MultiToolchain)
	if r.routeAllowanceID != "" {
		api = r.GraphQLReason(b.ExfilBudget)
	} else if !r.exempts("D10") {
		api, denial = w.exfil(r, 0, 0, 0, now, b.ExfilBudget)
		// In identity scope the ledger normally rejects oversized page sizes.
		if w.c.opt.RequestOnly && b.ExfilBudget.BlockScope == "identity" && r.PageSize > 0 && api != enforce.GraphQLBlock && r.ScopeKey() != "" && r.RouteTemplate != "" {
			prefix, l := EffectiveLimitsForRoute(r.RouteTemplate, b.ExfilBudget)
			f := r.budgetFacts()
			f.API = r.apiRoute()
			if f.Metered(prefix) && r.PageSize > l.BlockRecords {
				api, denial = enforce.ExfilBlock, budget.Signal{Unit: BudgetRequestTooLarge}
			}
		}
	}
	if !r.exempts("D11") {
		mcp = w.mcpGuard(r, now, b.MCPGuard)
	}
	// An advisory warning is the last choice. It cannot replace a
	// challenge or a hard policy decision from another detector.
	advisory := api == enforce.ExfilChallenge && r.budgetFacts().Advisory(b.ExfilBudget)
	switch {
	case prior == enforce.DeniedSweep:
	case paths == enforce.PathSweepBlock:
		prior = paths
	case api == enforce.ExfilBlock || api == enforce.GraphQLBlock:
		return api, denial, false
	case mcp == enforce.MCPBatchBlock || mcp == enforce.MCPToolBudgetBlock:
		prior = mcp
	case api != "" && !advisory:
		prior = api
	case mcp != "":
		onlyMCP := prior == "" && api == "" && paths == "" && !tools
		return mcp, budget.Signal{}, onlyMCP && r.MCPAdvisory(mcp, b.ExfilBudget)
	case paths != "":
		prior = paths
	case tools:
		prior = enforce.MultiToolchain
	case prior == "":
		prior = api
	}
	if prior == enforce.ExfilChallenge {
		return prior, denial, false
	}
	return prior, budget.Signal{}, false
}

// Reserve after shard admission so a timed-out decision or a locally
// challenged request cannot leak a slot. Remote I/O never holds a shard here.
func (c *Coordinator) reserve(parent context.Context, r RequestFacts, a *Admission) {
	d := &a.Decision
	if r.ScopeKey() == "" || r.RouteTemplate == "" || (r.Method != "GET" && r.Method != "POST") {
		return
	}
	e := r.pack.DetectorRules().ExfilBudget
	prefix, l := EffectiveLimitsForRoute(r.RouteTemplate, e)
	f := r.budgetFacts()
	f.API = r.apiRoute()
	if !f.Metered(prefix) {
		return
	}
	q := f.Reservation(e, l, r.Tenant, r.ScopeKey(), evidence.ID(r.RouteTemplate), d.Action == enforce.ActionBlock)
	ctx, cancel := context.WithTimeout(parent, c.opt.Timeout)
	defer cancel()
	grant, err := c.ledger.Reserve(ctx, q)
	if err != nil || grant.Degraded {
		c.storeErrors.Add(1)
		d.Degraded = true
		if !c.opt.FailOpen && !q.CheckOnly {
			c.apply(d, r, enforce.Unavailable)
		}
		return
	}
	prior := budget.Decision{Action: d.Action, Would: d.WouldAction, Warning: d.DetectorID == "D10" && d.Outcome == "warning_only"}
	reason, unit := f.AfterReserve(e, l, q, grant, prior, &a.Budget)
	// A shared D10 warning has the same priority as a local one.
	if reason == enforce.ExfilChallenge && d.DetectorID == "D11" && d.Outcome == "warning_only" {
		reason = enforce.MCPAbuseChallenge
	}
	if reason != "" {
		c.apply(d, r, reason)
		if unit != "" {
			d.BudgetUnit = string(unit)
		}
	}
	if grant.Allowed {
		if d.Action == enforce.ActionChallenge {
			c.settleLease(grant.Lease, 0)
			return
		}
		a.lease = grant.Lease
	}
}
