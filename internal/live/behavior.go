package live

import (
	"container/list"
	"context"
	"strings"
	"time"

	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/evidence"
	"github.com/0xauditx/trailglass/internal/rules"
	"github.com/0xauditx/trailglass/internal/state"
	"github.com/0xauditx/trailglass/internal/store"
)

// One node per distinct value, ordered by last observation. Expiry and
// capacity enforcement visit only evicted nodes, even on large page limits.
type seen[T comparable] struct {
	id T
	at time.Time
}

type distinct[T comparable] struct {
	entries map[T]*list.Element
	order   list.List
}

func (m *distinct[T]) track(id T, now, cut time.Time, limit int) int {
	var zero T
	if id != zero {
		if m.entries == nil {
			m.entries = make(map[T]*list.Element)
		}
		if node := m.entries[id]; node != nil {
			node.Value = seen[T]{id, now}
			m.order.MoveToBack(node)
		} else {
			m.entries[id] = m.order.PushBack(seen[T]{id, now})
		}
	}
	for head := m.order.Front(); head != nil; head = m.order.Front() {
		first := head.Value.(seen[T])
		if first.at.After(cut) && len(m.entries) <= limit {
			break
		}
		delete(m.entries, first.id)
		m.order.Remove(head)
	}
	return len(m.entries)
}

type increment struct {
	at time.Time
	n  int64
}

type volume struct {
	samples []increment
	total   int64
}

// Retaining only the newest suffix reaching the block threshold is exact:
// older increments expire first and cannot change either decision.
func (v *volume) count(n, limit int, now, cut time.Time) int64 {
	return v.count64(int64(n), int64(limit), now, cut)
}

func (v *volume) count64(n, limit int64, now, cut time.Time) int64 {
	delta := min(max(n, 0), limit)
	// Drop excess from the oldest samples before adding a potentially
	// MaxInt64-sized increment. Only the newest limit units can affect expiry.
	for len(v.samples) > 0 {
		head := v.samples[0]
		if head.at.After(cut) && v.total-head.n < limit-delta {
			if excess := v.total - (limit - delta); excess > 0 {
				v.samples[0].n -= excess
				v.total -= excess
			}
			break
		}
		v.total -= head.n
		v.samples = v.samples[1:]
	}
	if delta > 0 {
		v.samples = append(v.samples, increment{now, delta})
		v.total += delta
	}
	return v.total
}

type pathWindow struct {
	paths  distinct[uint64]
	errors volume
}
type routeWindow struct {
	pages   distinct[string]
	records volume
	bytes   volume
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
		usage.ToolCalls = max(usage.ToolCalls, v.toolCalls.count(r.MCPToolCalls, g.BlockToolCalls, now, cut))
		usage.SensitiveCalls = max(usage.SensitiveCalls, v.sensitiveCalls.count(sensitive, g.SensitiveToolBlockCalls, now, cut))
		usage.EnumCalls = max(usage.EnumCalls, v.enumCalls.count(r.MCPEnumCalls, g.ChallengeEnumCalls, now, cut))
		usage.ResourceReads = max(usage.ResourceReads, v.resourceReads.count(r.MCPResourceReads, g.BlockResourceReads, now, cut))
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
	paths := v.paths.track(hash, now, cut, p.MaxTrackedPathsPerScope)
	n := 0
	switch status {
	case 400, 401, 403, 404, 405, 500:
		n = 1
	case 429:
		if !p.Discount429 {
			n = 1
		}
	}
	errors := v.errors.count(n, p.BlockErrors, now, cut)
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
	families.track(r.ToolFamily, now, now.Add(-window), 64)
	w.families.Put(k, families, now.Add(window))
	var browser, scannerOrAgent bool
	nonBrowserCount := 0
	for family := range families.entries {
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

func limitsFor(route string, e rules.ExfilBudget) rules.Limits {
	limits, longest := e.Limits, 0
	for _, o := range e.RouteOverrides {
		if len(o.PathPrefix) > longest && strings.HasPrefix(route, o.PathPrefix) {
			limits, longest = o.Limits, len(o.PathPrefix)
		}
	}
	return limits
}

func (r RequestFacts) GraphQLReason(e rules.ExfilBudget) string {
	if r.GraphQLIntrospection && e.GraphQLBlockIntrospection || r.GraphQLAliases > 2*e.GraphQLMaxAliases {
		return enforce.GraphQLBlock
	}
	if r.GraphQLIntrospection || r.GraphQLAliases > e.GraphQLMaxAliases {
		return enforce.GraphQLAbuse
	}
	return ""
}

func (r RequestFacts) advisory(e rules.ExfilBudget) bool {
	return e.APIWarning == "observe" && !(r.Method == "GET" && r.BrowserNavigation)
}

// Only a hard route limit populates BudgetDenial. Warnings and identity
// restrictions still carry the unit that triggered the decision.
type budgetSignal struct {
	BudgetDenial
	unit BudgetKind
}

func (w *worker) exfil(r RequestFacts, records int, used, observed int64, now time.Time, e rules.ExfilBudget) (string, budgetSignal) {
	var denial budgetSignal
	graphql := r.GraphQLReason(e)
	if graphql == enforce.GraphQLBlock || r.ScopeKey() == "" || r.RouteTemplate == "" {
		return graphql, denial
	}
	l := limitsFor(r.RouteTemplate, e)
	route := e.BlockScope == "route"
	if route && r.PageSize > l.BlockRecords {
		denial.include(BudgetRequestTooLarge, 0)
		return enforce.ExfilBlock, denial
	}
	k := state.Key{Tenant: r.Tenant, ID: evidence.ID(r.ScopeKey(), r.RouteTemplate)}
	v, ok := w.routes.Get(k)
	if !ok {
		if r.PaginationStep == "" && records <= 0 && used <= 0 && (observed <= 0 || l.BlockBytes == 0) {
			return graphql, denial
		}
		v = new(routeWindow)
	}
	window := time.Duration(e.Window)
	cut := now.Add(-window)
	total := v.records.count(records, l.BlockRecords, now, cut)
	var bytes int64
	if l.BlockBytes > 0 {
		bytes = v.bytes.count64(observed, l.BlockBytes, now, cut)
	}
	w.routes.Put(k, v, now.Add(window))
	var pages int
	if route {
		// Once the page threshold is reached, retries (including the
		// oldest page itself) must not move the recovery deadline.
		pages = v.pages.track("", now, cut, l.BlockPages)
		if total >= int64(l.BlockRecords) {
			denial.include(BudgetRecords, v.records.samples[0].at.Sub(cut))
		}
		if l.BlockBytes > 0 && bytes >= l.BlockBytes {
			denial.include(BudgetBytes, v.bytes.samples[0].at.Sub(cut))
		}
		if denial.Kind == "" && pages < l.BlockPages && r.PaginationStep != "" {
			pages = v.pages.track(r.PaginationStep, now, cut, l.BlockPages)
		}
		if pages >= l.BlockPages {
			denial.include(BudgetPages, v.pages.order.Front().Value.(seen[string]).at.Sub(cut))
		}
		if denial.Kind != "" {
			return enforce.ExfilBlock, denial
		}
	} else {
		pages = v.pages.track(r.PaginationStep, now, cut, l.BlockPages)
	}
	total = max(total, used)
	switch {
	case pages >= l.BlockPages:
		return enforce.ExfilBlock, budgetSignal{unit: BudgetPages}
	case total >= int64(l.BlockRecords):
		return enforce.ExfilBlock, budgetSignal{unit: BudgetRecords}
	case l.BlockBytes > 0 && bytes >= l.BlockBytes:
		return enforce.ExfilBlock, budgetSignal{unit: BudgetBytes}
	case graphql != "":
		return graphql, denial
	case pages >= l.ChallengePages:
		return enforce.ExfilChallenge, budgetSignal{unit: BudgetPages}
	case total >= int64(l.ChallengeRecords):
		return enforce.ExfilChallenge, budgetSignal{unit: BudgetRecords}
	case l.ChallengeBytes > 0 && bytes >= l.ChallengeBytes:
		return enforce.ExfilChallenge, budgetSignal{unit: BudgetBytes}
	}
	return graphql, denial
}

func (w *worker) behavior(r RequestFacts, now time.Time, prior string) (string, budgetSignal) {
	var denial budgetSignal
	b := r.pack.DetectorRules()
	var paths, api, mcp string
	if !r.exempts("D08") {
		paths = w.pathSweep(r, r.PathHash, 0, now, b.PathSweep)
	}
	tools := !r.exempts("D09") && w.tools(r, now, b.MultiToolchain)
	if !r.exempts("D10") {
		api, denial = w.exfil(r, 0, 0, 0, now, b.ExfilBudget)
	}
	if !r.exempts("D11") {
		mcp = w.mcpGuard(r, now, b.MCPGuard)
	}
	// An advisory warning is the last choice. It cannot replace a
	// challenge or a hard policy decision from another detector.
	advisory := api == enforce.ExfilChallenge && r.advisory(b.ExfilBudget)
	switch {
	case prior == enforce.DeniedSweep:
	case paths == enforce.PathSweepBlock:
		prior = paths
	case api == enforce.ExfilBlock || api == enforce.GraphQLBlock:
		return api, denial
	case mcp == enforce.MCPBatchBlock || mcp == enforce.MCPToolBudgetBlock:
		prior = mcp
	case api != "" && !advisory:
		prior = api
	case mcp != "":
		prior = mcp
	case paths != "":
		prior = paths
	case tools:
		prior = enforce.MultiToolchain
	case prior == "":
		prior = api
	}
	if prior == enforce.ExfilChallenge {
		return prior, denial
	}
	return prior, budgetSignal{}
}

// Reserve after shard admission so a timed-out decision or a locally
// challenged request cannot leak a slot. Remote I/O never holds a shard here.
func (c *Coordinator) reserve(parent context.Context, r RequestFacts, a *Admission) {
	d := &a.Decision
	if r.ScopeKey() == "" || r.RouteTemplate == "" || (r.Method != "GET" && r.Method != "POST") {
		return
	}
	e := r.pack.DetectorRules().ExfilBudget
	api := strings.HasPrefix(r.RouteGroup, "api_") || strings.HasPrefix(r.RouteTemplate, "/api/") || strings.Contains(strings.ToLower(r.RouteTemplate), "graphql") || r.PaginationStep != "" || r.GraphQLRoute
	if !api {
		for _, o := range e.RouteOverrides {
			if strings.HasPrefix(r.RouteTemplate, o.PathPrefix) {
				api = true
				break
			}
		}
	}
	if !api {
		return
	}
	l := limitsFor(r.RouteTemplate, e)
	q := store.BudgetReservation{
		Tenant: r.Tenant, ScopeKey: r.ScopeKey(), RouteKey: evidence.ID(r.RouteTemplate),
		Window: time.Duration(e.Window), Limit: int64(l.BlockRecords),
		Cost: int64(max(1, r.PageSize)), MaxInflight: e.MaxInflightPerScope,
		CheckOnly: d.Action == enforce.ActionBlock,
	}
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
	if grant.Allowed {
		// With no other requests in flight the previous usage represents
		// settled records, including those served by another replica.
		if grant.Inflight == 1 && grant.Used-q.Cost >= int64(l.ChallengeRecords) && d.WouldAction == enforce.ActionAllow && d.Outcome != "warning_only" {
			c.apply(d, r, enforce.ExfilChallenge)
			if d.Action == enforce.ActionChallenge {
				c.settleLease(grant.Lease, 0)
				return
			}
		}
		a.lease = grant.Lease
		return
	}
	if q.CheckOnly && grant.Reason == "" {
		return
	}
	if d.WouldAction == enforce.ActionBlock && a.Budget.Kind == "" {
		return
	}
	kind := BudgetRecords
	switch grant.Reason {
	case store.DeniedInflight:
		kind = BudgetInflight
	case store.DeniedRequestTooLarge:
		kind = BudgetRequestTooLarge
	}
	if e.BlockScope == "route" {
		a.Budget.include(kind, grant.RetryAfter)
		if !q.CheckOnly {
			c.apply(d, r, enforce.ExfilBlock)
		}
		return
	}
	reason := enforce.ExfilChallenge
	// A solved challenge must never become an unreserved admission when
	// the store still refuses a slot.
	if grant.Used >= q.Limit || q.Cost > q.Limit-grant.Used || r.PoWPassed || !r.IsChallengeEligible || r.advisory(e) {
		reason = enforce.ExfilBlock
	}
	c.apply(d, r, reason)
	d.BudgetUnit = string(kind)
}
