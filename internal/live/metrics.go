package live

import (
	"maps"
	"strconv"
	"time"

	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/store"
)

var skipReasons = [...]string{"head", "upgrade", "no_body", "sse", "non_json", "unsupported_encoding", "global_budget_exceeded", "byte_only", "other"}

// MetricsSnapshot has fixed size. Labels belong to the registry, never
// to a request, an audit entry or a tenant worker.
type MetricsSnapshot struct {
	RouteAllowanceHits                                                   uint64
	ActiveRouteAllowances                                                int
	TotalRequests, Allowed, Blocked, Challenged, DecoyIsolated           uint64
	PoWSolved, Degraded, WouldBlock, WouldChallenge                      uint64
	ObservationDrops, InvalidEvents, BlockCapacityErrors                 uint64
	ExemptionHits, MarkerCorrelationRevocations                          uint64
	ActionDrops, AuditLogDrops, StoreErrors, BudgetHistoryDrops          uint64
	D10Responses, D10SensitiveKeyHits, D10RecordsInspected               uint64
	D10ExfilBlocks, D10SettlementErrors                                  uint64
	D10APIWarnings, D10BudgetReached, D10RouteDenials, D10IdentityBlocks uint64
	ActiveBlocks                                                         int
	DetectorHits                                                         [enforce.LiveDetectorCount]uint64
	UpstreamErrors                                                       [len(upstreamErrorReasons)]uint64
	D10ResponsesSkipped                                                  [len(skipReasons)]uint64
	DecideDuration                                                       [len(durationBounds) + 1]uint64
	DecideDurationSum                                                    float64
	HasStoreStats, StoreSyncError                                        bool
	StoreStats                                                           store.RedisStats
}

func (c *Coordinator) MetricsSnapshot() MetricsSnapshot {
	m := MetricsSnapshot{
		RouteAllowanceHits: c.routeAllowanceHits.Load(), ActiveRouteAllowances: c.allowances.count(),
		Allowed: c.allowed.Load(), Blocked: c.blocked.Load(), Challenged: c.challenged.Load(), DecoyIsolated: c.isolated.Load(),
		PoWSolved: c.solved.Load(), Degraded: c.degraded.Load(), WouldBlock: c.wouldBlock.Load(), WouldChallenge: c.wouldChallenge.Load(),
		ObservationDrops: c.dropped.Load(), InvalidEvents: c.invalid.Load(), BlockCapacityErrors: c.overflow.Load(),
		ExemptionHits: c.exemptionHits.Load(), MarkerCorrelationRevocations: c.revocations.Load(),
		ActionDrops: c.actionDrops.Load(), StoreErrors: c.storeErrors.Load(), ActiveBlocks: c.blocks.ActiveBlocks(),
		D10Responses: c.responses.Load(), D10SensitiveKeyHits: c.sensitiveHits.Load(), D10RecordsInspected: c.recordsInspected.Load(),
		D10APIWarnings: c.audit.apiWarnings.Load(), D10BudgetReached: c.budgetReached.Load(),
		D10RouteDenials: c.audit.routeDenials.Load(), D10IdentityBlocks: c.audit.identityBlocks.Load(),
		D10SettlementErrors: c.settlementErrors.Load(),
		DecideDurationSum:   float64(c.durationNS.Load()) / float64(time.Second),
	}
	m.D10ExfilBlocks = m.D10RouteDenials + m.D10IdentityBlocks
	m.TotalRequests = m.Allowed + m.Blocked + m.Challenged + m.DecoyIsolated
	for i := range c.audit.hits {
		m.DetectorHits[i] = c.audit.hits[i].Load()
	}
	for i := range c.upstreamErrors {
		m.UpstreamErrors[i] = c.upstreamErrors[i].Load()
	}
	for i := range c.skipped {
		m.D10ResponsesSkipped[i] = c.skipped[i].Load()
	}
	// Each observation increments one bin. Accumulate in order so the
	// histogram stays monotonic even while concurrent requests finish.
	var count uint64
	for i := range c.duration {
		count += c.duration[i].Load()
		m.DecideDuration[i] = count
	}
	if h := c.opt.History; h != nil {
		m.BudgetHistoryDrops = h.Dropped()
	}
	if c.opt.AuditLog != nil {
		m.AuditLogDrops = c.opt.AuditLog.Dropped()
	}
	if provider, ok := c.ledger.BudgetStore.(store.StatsProvider); ok {
		m.StoreStats, m.HasStoreStats = provider.Stats(), true
	}
	if c.opt.SyncedBlocks != nil {
		m.StoreSyncError = c.opt.SyncedBlocks.SyncError()
	}
	return m
}

func (m *MetricsSnapshot) Detectors(yield func(string, uint64) bool) {
	for i, id := range detectorIDs {
		if !yield(id, m.DetectorHits[i]) {
			return
		}
	}
}

func (m *MetricsSnapshot) Upstream(yield func(string, uint64) bool) {
	for i, reason := range upstreamErrorReasons {
		if !yield(reason, m.UpstreamErrors[i]) {
			return
		}
	}
}

func (m *MetricsSnapshot) Skips(yield func(string, uint64) bool) {
	for i, reason := range skipReasons {
		if !yield(reason, m.D10ResponsesSkipped[i]) {
			return
		}
	}
}

var durationLabels = func() [len(durationBounds) + 1]string {
	var labels [len(durationBounds) + 1]string
	for i, bound := range durationBounds {
		labels[i] = strconv.FormatFloat(bound.Seconds(), 'f', -1, 64)
	}
	labels[len(durationBounds)] = "+Inf"
	return labels
}()

func (m *MetricsSnapshot) Durations(yield func(string, uint64) bool) {
	for i, le := range durationLabels {
		if !yield(le, m.DecideDuration[i]) {
			return
		}
	}
}

// Only the full console snapshot materializes the JSON maps and slices.
func (m *MetricsSnapshot) populate(s *LiveSnapshot) {
	s.Allowed, s.Blocked, s.Challenged, s.DecoyIsolated = m.Allowed, m.Blocked, m.Challenged, m.DecoyIsolated
	s.TotalRequests, s.PoWSolved, s.Degraded = m.TotalRequests, m.PoWSolved, m.Degraded
	s.DetectorHits = maps.Collect(m.Detectors)
	s.UpstreamErrors = maps.Collect(m.Upstream)
	s.D10ResponsesSkipped = maps.Collect(m.Skips)
	s.DecideDuration = make([]DurationBucket, 0, len(m.DecideDuration))
	for le, count := range m.Durations {
		s.DecideDuration = append(s.DecideDuration, DurationBucket{UpperBound: le, Count: count})
	}
	s.DecideDurationSum = m.DecideDurationSum
	s.Counters["marker_correlation_revocations"] = m.MarkerCorrelationRevocations
	s.Counters["observation_drops"] = m.ObservationDrops
	s.Counters["invalid_events"] = m.InvalidEvents
	s.Counters["block_capacity_errors"] = m.BlockCapacityErrors
	s.Counters["would_block"] = m.WouldBlock
	s.Counters["would_challenge"] = m.WouldChallenge
	s.Counters["route_allowance_hits"] = m.RouteAllowanceHits
	s.Counters["active_route_allowances"] = uint64(m.ActiveRouteAllowances)
	s.Counters["exemption_hits"] = m.ExemptionHits
	s.Counters["d10_settlement_errors"] = m.D10SettlementErrors
	s.Counters["d10_responses"] = m.D10Responses
	s.Counters["d10_sensitive_key_hits"] = m.D10SensitiveKeyHits
	s.Counters["d10_records_inspected"] = m.D10RecordsInspected
	s.Counters["d10_exfil_blocks"] = m.D10ExfilBlocks
	s.Counters["d10_api_warnings"] = m.D10APIWarnings
	s.Counters["d10_budget_reached"] = m.D10BudgetReached
	s.Counters["d10_route_denials"] = m.D10RouteDenials
	s.Counters["d10_identity_blocks"] = m.D10IdentityBlocks
	s.Counters["action_drops"] = m.ActionDrops
	s.Counters["audit_log_drops"] = m.AuditLogDrops
	s.Counters["budget_history_drops"] = m.BudgetHistoryDrops
	s.Counters["store_errors"] = m.StoreErrors
	if m.StoreSyncError {
		s.Counters["store_sync_error"] = 1
	}
	if m.HasStoreStats {
		stats := m.StoreStats
		s.StoreStats = &stats
	}
}
