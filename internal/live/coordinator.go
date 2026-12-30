package live

import (
	"context"
	"crypto/rand"
	"hash/maphash"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/0xauditx/trailglass/internal/budget"
	"github.com/0xauditx/trailglass/internal/config"
	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/engine"
	"github.com/0xauditx/trailglass/internal/event"
	"github.com/0xauditx/trailglass/internal/evidence"
	"github.com/0xauditx/trailglass/internal/rules"
	"github.com/0xauditx/trailglass/internal/state"
	"github.com/0xauditx/trailglass/internal/store"
)

type job struct {
	routeAllowanceID string
	profile          chan map[string]profileCounts
	req              *RequestFacts
	resp             *ResponseFacts
	pack             *rules.Snapshot
	settled          int64
	mode             enforce.Mode
	reply            chan Admission
	snapshot         chan engine.Snapshot
	ctx              context.Context
}

var detectorIDs = enforce.LiveDetectorIDs()
var upstreamErrorReasons = [...]string{"dns", "connect", "tls", "timeout", "canceled", "other"}
var durationBounds = [...]time.Duration{100 * time.Microsecond, 500 * time.Microsecond, time.Millisecond, 5 * time.Millisecond, 10 * time.Millisecond, 25 * time.Millisecond, 50 * time.Millisecond}

// Both request decisions and response-triggered restrictions pass through Add.
// Remediation callbacks may be dropped or expanded into multiple actions.
type decisionAudit struct {
	*enforce.Audit
	hits                                      [enforce.LiveDetectorCount]atomic.Uint64
	routeDenials, identityBlocks, apiWarnings atomic.Uint64
	log                                       func(Decision)
}

func (a *decisionAudit) Add(d Decision) {
	a.Audit.Add(d)
	if i := slices.Index(detectorIDs, d.DetectorID); i >= 0 {
		a.hits[i].Add(1)
	}
	if d.Action == enforce.ActionBlock && len(d.ReasonCodes) > 0 && d.ReasonCodes[0] == enforce.ExfilBlock {
		if d.BudgetScope == "route" {
			a.routeDenials.Add(1)
		} else {
			a.identityBlocks.Add(1)
		}
	}
	if d.DetectorID == "D10" && d.Outcome == "warning_only" {
		a.apiWarnings.Add(1)
	}
	if a.log != nil {
		a.log(d)
	}
}

type Coordinator struct {
	allowances                                                routeAllowances
	routeAllowanceHits                                        atomic.Uint64
	responses, recordsInspected, sensitiveHits, budgetReached atomic.Uint64
	settlementErrors, exemptionHits, revocations              atomic.Uint64
	ledger                                                    store.BudgetLedger
	upstreamErrors                                            [len(upstreamErrorReasons)]atomic.Uint64
	skipped                                                   [len(skipReasons)]atomic.Uint64
	duration                                                  [len(durationBounds) + 1]atomic.Uint64
	durationNS                                                atomic.Uint64

	viewOnce                 sync.Once
	view                     atomic.Pointer[budgetView]
	rules                    atomic.Pointer[rules.Snapshot]
	actions                  chan responseAction
	actionsDone              chan struct{}
	actionDrops, storeErrors atomic.Uint64
	opt                      Options
	current                  atomic.Value
	blocks                   *enforce.Blocks
	audit                    decisionAudit
	seed                     maphash.Seed
	shards                   [8]chan job
	stop                     chan struct{}
	once                     sync.Once
	wg                       sync.WaitGroup
	rateMu                   sync.Mutex
	buckets                  [10]struct {
		tick  int64
		count uint64
	}
	allowed, challenged, blocked, isolated        atomic.Uint64
	solved, degraded, dropped                     atomic.Uint64
	invalid, wouldBlock, wouldChallenge, overflow atomic.Uint64
	// Each shard owns its cache. The index is immutable once New returns.
	mcp map[*worker]*state.Cache[*mcpWindow]
}

// RouteCapacity is the per-tenant quota on a single worker.
func RouteCapacity(cfg config.Config) int {
	return max(1, int(float64(max(1, cfg.MaxActiveSessions/len(Coordinator{}.shards)))*cfg.MaxTenantShare))
}

func New(o Options) (*Coordinator, error) {
	if o.Engine.PolicyVersion == "" {
		o.Engine = config.Default()
	}
	if o.Mode == "" {
		o.Mode = enforce.ModeShadow
	}
	if o.QueueSize == 0 {
		o.QueueSize = 256
	}
	if o.Timeout == 0 {
		o.Timeout = 25 * time.Millisecond
	}
	if o.SweepThreshold == 0 {
		o.SweepThreshold = 12
	}
	if o.DenialThreshold == 0 {
		o.DenialThreshold = 5
	}
	if o.SweepWindow == 0 {
		o.SweepWindow = 30 * time.Second
	}
	if !o.Mode.Valid() || o.QueueSize < 1 || o.QueueSize > 65536 || o.Timeout <= 0 || o.SweepThreshold < 1 || o.SweepThreshold >= 64 || o.DenialThreshold < 1 || o.DenialThreshold > 64 || o.SweepWindow <= 0 || o.Engine.Validate() != nil {
		return nil, config.ErrInvalid
	}
	if o.Rules == nil {
		var err error
		o.Rules, err = rules.Load("")
		if err != nil {
			return nil, err
		}
	}
	if o.StoreBackend == "" {
		o.StoreBackend = "memory"
	}
	c := &Coordinator{opt: o, audit: decisionAudit{Audit: enforce.NewAudit(o.Engine.MaxAuditRecords)}, seed: maphash.MakeSeed(), stop: make(chan struct{})}
	if o.Budgets != nil {
		c.ledger = store.BudgetLedger{BudgetStore: o.Budgets}
	}
	if o.AuditLog != nil {
		c.audit.log = o.AuditLog.Log
	}
	if !c.SetRules(o.Rules) {
		return nil, config.ErrInvalid
	}
	var backend enforce.RestrictionBackend
	if o.SyncedBlocks != nil {
		backend = restrictionBackend{o.SyncedBlocks, &c.storeErrors}
	}
	c.blocks = enforce.NewBlocksWithBackend(65536, backend)
	if o.OnAction != nil {
		c.actions = make(chan responseAction, o.QueueSize)
		c.actionsDone = make(chan struct{})
		go c.dispatchActions()
	}
	c.SetMode(o.Mode)
	c.mcp = make(map[*worker]*state.Cache[*mcpWindow], len(c.shards))
	for i := range c.shards {
		w := &worker{c: c, jobs: make(chan job, o.QueueSize)}
		cfg := o.Engine
		w.initWindows(max(1, cfg.MaxActiveSessions/len(c.shards)), cfg.MaxTenantShare)
		w.sweeps = state.NewCache(max(1, cfg.MaxActiveSessions/len(c.shards)), cfg.MaxTenantShare, func(state.Key, *sweep, state.Removal) {})
		w.signals = state.NewCache(max(1, cfg.MaxActiveSessions/len(c.shards)), cfg.MaxTenantShare, func(state.Key, signal, state.Removal) {})
		var err error
		w.engine, err = engine.NewWithSink(cfg, engine.Sink{OnFinding: w.finding, OnEdge: func(edge evidence.EvidenceEdge) {
			if edge.State == evidence.Revoked {
				c.revocations.Add(1)
			}
		}})
		if err != nil {
			c.Close()
			return nil, err
		}
		c.shards[i] = w.jobs
		c.wg.Add(1)
		go w.run()
	}
	return c, nil
}

func (c *Coordinator) SetRules(s *rules.Snapshot) bool {
	if s == nil || s.Hash() == "" {
		return false
	}
	// Serialize publication with the rules-hash check at allowance creation.
	c.allowances.mu.Lock()
	defer c.allowances.mu.Unlock()
	if old := c.rules.Swap(s); old != nil && old.Hash() != s.Hash() {
		// A reload and rollback can occur between two reads of the view.
		if v := c.view.Load(); v != nil {
			v.revision.Add(1)
		}
	}
	return true
}
func (c *Coordinator) RequestOnly() bool      { return c.opt.RequestOnly }
func (c *Coordinator) Rules() *rules.Snapshot { return c.rules.Load() }

func (c *Coordinator) Close() {
	c.once.Do(func() {
		// Prevent a late budget worker from joining after Wait.
		c.viewOnce.Do(func() {})
		close(c.stop)
		c.wg.Wait()
		c.blocks.Stop()
		if c.actions != nil {
			close(c.actions)
			<-c.actionsDone
		}
	})
}
func (c *Coordinator) shard(tenant string) chan job {
	return c.shards[maphash.String(c.seed, tenant)%uint64(len(c.shards))]
}

func (c *Coordinator) mode() enforce.Mode { return c.current.Load().(enforce.Mode) }
func (c *Coordinator) SetMode(m enforce.Mode) bool {
	if !m.Valid() {
		return false
	}
	c.current.Store(m)
	return true
}

func (c *Coordinator) AddBlock(k enforce.Target, ttl time.Duration) bool { return c.blocks.Add(k, ttl) }
func (c *Coordinator) TryRemoveBlock(k enforce.Target) bool              { return c.blocks.TryRemove(k) }
func (c *Coordinator) RemoveBlock(k enforce.Target)                      { c.blocks.Remove(k) }
func (c *Coordinator) AddAllowlist(k enforce.Target, ttl time.Duration) bool {
	return c.blocks.AddAllowlist(k, ttl)
}

func (c *Coordinator) RemoveAllowlist(k enforce.Target) { c.blocks.RemoveAllowlist(k) }
func (c *Coordinator) Solved()                          { c.solved.Add(1) }
func (c *Coordinator) block(k enforce.Target, ttl time.Duration, reason string) bool {
	if !c.blocks.AddDetected(k, ttl, reason) {
		c.overflow.Add(1)
		return false
	}
	return true
}

// A shared FIFO preserves the order between a response and the next request
// while admission of observations is always non-blocking.
func (w *worker) run() {
	defer w.c.wg.Done()
	for {
		select {
		case <-w.c.stop:
			// Finish already admitted observations before the store is closed.
			for range len(w.jobs) {
				if j := <-w.jobs; j.resp != nil {
					w.observe(*j.resp, j.pack, j.mode, j.settled, j.routeAllowanceID, time.Now().UTC())
				}
			}
			return
		case j := <-w.jobs:
			now := time.Now().UTC()
			w.paths.Advance(now)
			w.families.Advance(now)
			w.routes.Advance(now)
			w.c.mcp[w].Advance(now)
			w.sweeps.Advance(now)
			w.signals.Advance(now)
			w.engine.AdvanceClock(now)
			switch {
			case j.profile != nil:
				j.profile <- w.profile.counts()
			case j.snapshot != nil:
				j.snapshot <- w.engine.Snapshot()
			case j.resp != nil:
				w.observe(*j.resp, j.pack, j.mode, j.settled, j.routeAllowanceID, now)
			case j.ctx.Err() == nil:
				j.reply <- w.decide(*j.req, now)
			}
		}
	}
}

func (c *Coordinator) settleLease(lease store.BudgetLease, actual int64) store.Settlement {
	// Client cancellation must not cancel the accounting for delivered data.
	timeout := max(75*time.Millisecond, min(c.opt.Timeout, 250*time.Millisecond))
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	result, err := c.ledger.SettleBudget(ctx, lease, actual)
	if err != nil {
		c.storeErrors.Add(1)
		c.settlementErrors.Add(1)
		if h := c.opt.History; h != nil {
			h.Drop()
		}
		return store.Settlement{Outcome: store.SettlementError}
	}
	return result
}

// ObserveAdmission settles before the non-blocking handoff. A full shard
// can discard profiling, never the settlement.
func (c *Coordinator) ObserveAdmission(a Admission, r ResponseFacts) {
	var settled int64
	if a.HasLease() {
		settled = c.settleLease(a.lease, int64(max(0, r.RecordCount))).Used
	}
	if h := c.opt.History; h != nil && c.ledger.BudgetStore != nil {
		h.Settle(r.RequestID, r.RecordCount, a.HasLease())
	}
	r.ExemptDetectors = slices.Clone(r.ExemptDetectors)
	c.recordMeasurement(r)

	if r.RequestID == "" {
		r.RequestID = rand.Text()
	}
	select {
	case c.shard(r.Tenant) <- job{resp: &r, pack: a.pack, mode: a.Mode, settled: settled, routeAllowanceID: a.routeAllowanceID}:
		return
	case <-c.stop:
	default:
	}
	c.dropped.Add(1)
	if h := c.opt.History; h != nil {
		h.Drop()
	}
}

func (c *Coordinator) recordMeasurement(r ResponseFacts) {
	// Inspection has completed even if the observation queue is saturated.
	if r.Status != 0 {
		c.responses.Add(1)
		c.sensitiveHits.Add(uint64(max(0, r.SensitiveKeyHits)))
	}
	if r.SkippedReason != "" {
		i := slices.Index(skipReasons[:], r.SkippedReason)
		if i < 0 {
			i = len(skipReasons) - 1
		}
		c.skipped[i].Add(1)
	} else if r.RecordCount > 0 {
		c.recordsInspected.Add(uint64(r.RecordCount))
	}
}

// ObserveGateway is called by the exclusive owner of a pending request.
// A retry may find the previous commit succeeded but its reply was lost.
// Only a successful local handoff finishes that retry.
func (c *Coordinator) ObserveGateway(a Admission, r ResponseFacts, retry bool) store.SettlementOutcome {
	result := store.Settlement{Outcome: store.SettlementApplied}
	if a.HasLease() {
		result = c.settleLease(a.lease, int64(r.RecordCount))
		switch result.Outcome {
		case store.SettlementApplied:
		case store.SettlementAlreadyConsumed:
			if !retry {
				return result.Outcome
			}
		case store.SettlementExpired:
			return result.Outcome
		default:
			return store.SettlementError
		}
	}
	r.ExemptDetectors = slices.Clone(r.ExemptDetectors)
	j := job{resp: &r, pack: a.pack, mode: a.Mode, settled: result.Used, routeAllowanceID: a.routeAllowanceID}
	select {
	case c.shard(r.Tenant) <- j:
		c.recordMeasurement(r)
		return result.Outcome
	case <-c.stop:
	default:
	}
	// No observation was queued. The gateway keeps the same digest for retry.
	return store.SettlementError
}

func (r RequestFacts) FingerprintRef() string {
	if r.fingerprint != "" {
		return r.fingerprint
	}
	if r.NetworkRef == "" {
		return ""
	}
	return evidence.ID("fp", r.Tenant, r.NetworkRef, r.JA4, r.UAClass)
}

func (r RequestFacts) ScopeKey() string {
	target := r.target()
	if target.Ref == "" {
		return ""
	}
	if target.Scope == enforce.FingerprintNet {
		return "fp." + target.Ref
	}
	return string(target.Scope) + "." + target.Ref
}

func (r RequestFacts) targets() [3]enforce.Target {
	// Only the primary identity participates in client restrictions. Keep
	// explicit network and honey policy independent of that identity.
	primary := r.target()
	network := enforce.Target{Tenant: r.Tenant, Scope: enforce.Network, Ref: r.NetworkRef}
	honey := ""
	if r.HoneyKeyValid {
		honey = r.HoneyKeyRef
	}
	targets := [3]enforce.Target{primary, network, {Tenant: r.Tenant, Scope: enforce.HoneyKey, Ref: honey}}
	// Preserve network-first precedence for anonymous fingerprint lookups.
	if primary.Scope == enforce.FingerprintNet {
		targets[0], targets[1] = network, primary
	}
	return targets
}

func (c *Coordinator) active(r RequestFacts) (enforce.Block, bool) {
	for _, k := range r.targets() {
		if k.Ref != "" {
			if b, ok := c.blocks.Lookup(k); ok {
				return b, true
			}
		}
	}
	return enforce.Block{}, false
}

// Declarative exemptions never participate in active restriction lookup.
func (r RequestFacts) exempts(detector string) bool {
	return detector != "D03" && detector != "D06" && slices.Contains(r.ExemptDetectors, detector)
}

func (c *Coordinator) exempt(r RequestFacts) bool {
	for _, k := range r.targets() {
		if k.Ref != "" && c.blocks.IsAllowlisted(k) {
			return true
		}
	}
	return false
}

func (c *Coordinator) base(r RequestFacts) Decision {
	target := r.target()
	d := Decision{
		TenantRef: r.Tenant, Mode: c.mode(), RouteAllowanceID: r.routeAllowanceID, PolicyVersion: c.opt.Engine.PolicyVersion,
		DecisionID: "d_" + rand.Text(), Scope: target.Scope, TargetRef: target.Ref,
		DecidedAt: time.Now().UTC(), JA4: r.JA4,
	}
	if len(r.ExemptDetectors) > 0 && event.ValidRef(r.ExemptionID) {
		d.ExemptionID = r.ExemptionID
	}
	return d
}

func basis(d *Decision, r RequestFacts, reason string) enforce.Detector {
	if reason != "" {
		d.ReasonCodes = []string{reason}
	}
	detector := enforce.DetectorForReason(reason)
	d.DetectorID = detector.ID
	if detector.ID == "D03" || detector.ID == "D06" {
		d.ExemptionID = ""
	}
	d.Action, d.WouldAction = enforce.Resolve(d.Mode, reason, r.IsChallengeEligible, r.PoWPassed)
	return detector
}

func (c *Coordinator) existing(d *Decision, r RequestFacts, b enforce.Block) {
	basis(d, r, b.Reason)
	d.ExemptionID = ""
	if b.Reason == enforce.ExfilBlock {
		d.BudgetScope = "identity"
	}
	d.Scope, d.TargetRef, d.ExpiresAt = b.Scope, b.Ref, b.ExpiresAt
}

func (c *Coordinator) apply(d *Decision, r RequestFacts, reason string) {
	detector := basis(d, r, reason)
	// A previous signal's observation window is not a restriction TTL.
	// In particular, D11 must only reject the current RPC.
	d.ExpiresAt = time.Time{}
	d.BudgetScope, d.BudgetUnit, d.Outcome = "", "", ""
	ttl := c.opt.Engine.PlanTTL.Std()
	if detector.ID == "D10" {
		var e rules.ExfilBudget
		if reason == enforce.ExfilBlock || reason == enforce.ExfilChallenge {
			e = r.pack.DetectorRules().ExfilBudget
			d.BudgetScope = e.BlockScope
			d.BudgetUnit = string(BudgetRecords)
		}
		result := r.budgetFacts().Resolve(e, d.Mode, reason, ttl)
		d.Action, d.WouldAction, ttl = result.Action, result.Would, result.TTL
		if result.Warning {
			d.Outcome = "warning_only"
		}
	}
	if d.WouldAction == enforce.ActionBlock && detector.PersistentTTL && ttl > 0 {
		d.ExpiresAt = time.Now().UTC().Add(ttl)
		if d.Action == enforce.ActionBlock && !c.block(enforce.Target{Tenant: d.TenantRef, Scope: d.Scope, Ref: d.TargetRef}, ttl, reason) {
			d.Degraded = true
		}
	}
}

func (c *Coordinator) fallback(r RequestFacts) Decision {
	if h := c.opt.History; h != nil {
		h.Drop()
	}
	// No exemptible detector ran for this decision.
	r.ExemptionID = ""
	d := c.base(r)
	d.Degraded = true
	// A timeout cannot override a local, already verified restriction.
	if r.IsSimulatedWrite {
		c.apply(&d, r, enforce.SimulatedWrite)
	} else if r.IsDecoyRoute && d.Mode == enforce.ModeChallenge {
		c.apply(&d, r, enforce.HoneyRoute)
	} else if b, ok := c.active(r); ok {
		c.existing(&d, r, b)
	} else if r.HoneyKeyValid {
		c.apply(&d, r, enforce.HoneySubmit)
	} else if r.IsDecoyRoute {
		c.apply(&d, r, enforce.HoneyRoute)
	} else if !c.opt.FailOpen {
		c.apply(&d, r, enforce.Unavailable)
	} else {
		c.apply(&d, r, "")
		d.ReasonCodes = []string{enforce.Unavailable}
	}
	return d
}

// PinRules reports whether inline MCP overflow matching used another
// snapshot while the request body was being read.
func (r *RequestFacts) PinRules(pack *rules.Snapshot) (rematchOverflow bool) {
	previous := r.pack
	r.pack = pack
	return previous != nil && previous != pack
}

// MatchMCPOverflow pins the rule version on the first name that cannot be
// queued. A concurrent reload must not split a batch across two policies.
func (c *Coordinator) MatchMCPOverflow(r *RequestFacts, name string) (bool, bool) {
	if r.pack == nil {
		r.pack = c.Rules()
	}
	return r.pack.MatchMCPTool(name)
}

func (c *Coordinator) Admit(ctx context.Context, r RequestFacts) Admission {
	start := time.Now()
	c.requestRate(true)
	// Keep request-side thresholds and the reservation on the same version.
	if r.pack == nil {
		r.pack = c.Rules()
	}
	if r.ExemptionID != "" && len(r.ExemptDetectors) > 0 {
		c.exemptionHits.Add(1)
	}
	if c.opt.History != nil && r.RequestID == "" {
		r.RequestID = rand.Text()
	}
	r.routeAllowanceID = c.routeAllowanceID(&r)
	if r.routeAllowanceID != "" {
		c.routeAllowanceHits.Add(1)
	}
	a := c.dispatch(ctx, r)
	a.routeAllowanceID = r.routeAllowanceID
	a.pack, a.Mode = r.pack, a.Decision.Mode
	d := &a.Decision
	// A local denial may coincide with a longer shared window. The same
	// single ledger operation then checks availability without taking a slot.
	checkShared := (budget.Decision{Action: d.Action}).CheckLedger(a.Budget)
	if !c.opt.RequestOnly && a.routeAllowanceID == "" && checkShared && c.ledger.BudgetStore != nil && !r.exempts("D10") && !d.Degraded && r.WorkloadClass != "authorized_batch" && !c.exempt(r) {
		c.reserve(ctx, r, &a)
	}

	setBudgetOutcome(d, a.Budget)
	if h := c.opt.History; h != nil && c.ledger.BudgetStore != nil {
		h.Reserve(r.RequestID, a.HasLease(), *d)
	}
	switch d.Action {
	case enforce.ActionBlock:
		c.blocked.Add(1)
	case enforce.ActionChallenge:
		c.challenged.Add(1)
	case enforce.ActionDecoyIsolate:
		c.isolated.Add(1)
	default:
		c.allowed.Add(1)
	}
	if d.Degraded {
		c.degraded.Add(1)
	}
	if d.WouldAction == enforce.ActionBlock && d.Action != enforce.ActionBlock {
		c.wouldBlock.Add(1)
	}
	if d.Action == enforce.ActionAllow && d.WouldAction == enforce.ActionChallenge {
		c.wouldChallenge.Add(1)
	}
	c.audit.Add(*d)
	c.budgetDecision(&r, d)
	if a.Budget.Kind == "" {
		c.notify(*d, r.NetworkRef)
	}
	elapsed := time.Since(start)
	i, _ := slices.BinarySearch(durationBounds[:], elapsed)
	c.duration[i].Add(1)
	c.durationNS.Add(uint64(elapsed))
	return a
}

func (c *Coordinator) dispatch(ctx context.Context, r RequestFacts) Admission {
	if r.RequestID == "" {
		r.RequestID = rand.Text()
	}
	r.RawPath = ""
	// A shard may finish after the caller's deadline.
	r.ExemptDetectors = slices.Clone(r.ExemptDetectors)
	r.MCPToolNames = slices.Clone(r.MCPToolNames)
	r.MCPToolCounts = slices.Clone(r.MCPToolCounts)
	if ctx.Err() != nil || !event.ValidRef(r.Tenant) {
		return Admission{Decision: c.fallback(r)}
	}
	ctx, cancel := context.WithTimeout(ctx, c.opt.Timeout)
	defer cancel()
	reply := make(chan Admission, 1)
	select {
	case c.shard(r.Tenant) <- job{req: &r, reply: reply, ctx: ctx}:
	default:
		return Admission{Decision: c.fallback(r)}
	}
	select {
	case d := <-reply:
		return d
	case <-c.stop:
	case <-ctx.Done():
	}
	return Admission{Decision: c.fallback(r)}
}

// RecordUpstreamError never retains arbitrary error text as a metric label.
func (c *Coordinator) RecordUpstreamError(reason string) {
	i := slices.Index(upstreamErrorReasons[:], reason)
	if i < 0 {
		i = len(upstreamErrorReasons) - 1 // other
	}
	c.upstreamErrors[i].Add(1)
}

// Snapshot takes an ordered copy on each owner. No worker state escapes.
func (c *Coordinator) Snapshot() LiveSnapshot {
	pack := c.Rules()
	s := LiveSnapshot{RulesHash: pack.Hash(), RulesVersion: pack.Version(), StoreBackend: c.opt.StoreBackend,
		BlockTTLSeconds: int64((c.opt.Engine.PlanTTL.Std() + time.Second - 1) / time.Second), SharedStore: c.opt.StoreBackend == "redis",
		Mode: c.mode(), Counters: map[string]uint64{}, BlastRadiusSummary: map[string]int{}}
	for _, ch := range c.shards {
		out := make(chan engine.Snapshot, 1)
		select {
		case ch <- job{snapshot: out}:
		case <-c.stop:
			return s
		}
		select {
		case <-c.stop:
			return s
		case x := <-out:
			s.Edges = append(s.Edges, x.Edges...)
			s.Findings = append(s.Findings, x.Findings...)
			s.Counters["events_processed"] += x.Counters.EventsProcessed
		}
	}
	m := c.MetricsSnapshot()
	m.populate(&s)
	s.RPS = c.requestRate(false)
	s.ActiveBlocks = c.blocks.List()
	s.RouteAllowanceScope = "instance_local"
	s.ActiveRouteAllowances = c.RouteAllowances("")
	for _, b := range s.ActiveBlocks {
		s.BlastRadiusSummary[string(b.Scope)]++
	}
	s.RecentDecisions = c.audit.List()
	// Project only the bounded audit tail. Replay findings remain untouched.
	for _, d := range s.RecentDecisions {
		switch d.DetectorID {
		case "D05", "D06", "D07", "D08", "D09", "D10", "D11":
		default:
			continue
		}
		confidence := "medium"
		if d.DetectorID == "D07" {
			confidence = "low"
		} else if d.WouldAction == enforce.ActionBlock {
			confidence = "high"
		}
		session := ""
		if d.Scope == enforce.Session {
			session = d.TargetRef
		}
		s.Findings = append(s.Findings, engine.Finding{
			FindingID: evidence.ID("live", d.DecisionID), Revision: 1, TenantRef: d.TenantRef, SessionRef: session,
			Detector: d.DetectorID, Kind: d.ReasonCodes[0], ReasonCodes: []string{d.ReasonCodes[0]},
			State: "active", TrustLevel: "observed", Confidence: confidence, UpdatedAt: d.DecidedAt,
			EvidenceRefs: []string{d.DecisionID}, IncompleteEvidence: d.Degraded,
		})
	}
	return s
}

// Sum ten 100 ms buckets so an idle shield returns to zero within a second.
func (c *Coordinator) requestRate(record bool) float64 {
	c.rateMu.Lock()
	defer c.rateMu.Unlock()
	tick := time.Now().UnixMilli() / 100
	if record {
		b := &c.buckets[tick%int64(len(c.buckets))]
		if b.tick != tick {
			b.tick = tick
			b.count = 0
		}
		b.count++
		return 0
	}
	var n uint64
	for _, b := range c.buckets {
		if b.tick > tick-10 && b.tick <= tick {
			n += b.count
		}
	}
	return float64(n)
}
