package review

import (
	"math"
	"slices"
	"strings"
	"time"

	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/history"
	"github.com/0xauditx/trailglass/internal/rules"
)

type Options struct {
	History, Routes string
	Base, Candidate *rules.Snapshot
	// Optional request-level verification, omitted from aggregate reports.
	OnDecision func(sequence uint64, baseline, candidate Outcome)
	OnDelivery func(sequence uint64, baseline, candidate Delivery)
}

type Delivery struct{ Records, Bytes int64 }

type routeStats struct {
	RouteImpact
	tallies [2]tally
}

type pending struct {
	request          *history.Request
	route            *routeStats
	sequence         uint64
	admissions       [2]admission
	counted, settled bool
	records          int
}

type replay struct {
	opts      Options
	report    Report
	header    history.Header
	policies  [2]history.Policy
	sims      []*simulation
	pending   map[string]*pending
	routes    map[string]*routeStats
	last      uint64
	elapsed   time.Duration
	drops     uint64
	ambiguous []string
}

func Run(o Options) (Report, error) {
	x := replay{opts: o, pending: map[string]*pending{}, routes: map[string]*routeStats{}}
	x.report = Report{Version: "1.0", Coverage: Coverage{Complete: true, Reasons: []string{}}, Changes: []Change{}}
	x.sims = []*simulation{newSimulation(&x.report.Baseline)}
	if o.Base != nil {
		x.policies[0] = history.Project(o.Base)
	}
	if o.Candidate != nil {
		x.policies[1] = history.Project(o.Candidate)
		x.report.Candidate = &Impact{}
		x.report.DenialRegression = &ReportRegression{}
		x.sims = append(x.sims, newSimulation(x.report.Candidate))
	}
	if err := history.Read(o.History, o.Routes, x.begin, x.visit); err != nil {
		return Report{}, err
	}
	x.finishSegment()
	x.finishPending()
	if len(x.sims) == 2 {
		x.report.NewlyDeniedIdentities = x.sims[1].total.newlyDenied(&x.sims[0].total)
	}
	x.report.Routes = make([]RouteImpact, 0, len(x.routes))
	for _, route := range x.routes {
		if route.Candidate != nil {
			route.NewlyDeniedIdentities = route.tallies[1].newlyDenied(&route.tallies[0])
			x.report.NewlyDeniedRouteIdentities += route.NewlyDeniedIdentities
			regression := route.tallies[1].regression(&route.tallies[0])
			route.DenialRegression = &regression
			x.report.DenialRegression.add(regression)
		}
		x.report.Routes = append(x.report.Routes, route.RouteImpact)
	}
	slices.SortFunc(x.report.Routes, compareRoutes)
	if x.report.Observed.Requests == 0 {
		x.report.Coverage.incomplete("no_requests")
	}
	slices.Sort(x.report.Coverage.Reasons)
	return x.report, nil
}

func (x *replay) finishSegment() {
	if x.header.Sealed && x.last != x.header.LastSequence {
		x.report.Coverage.incomplete("sequence_gap")
	}
}

func (x *replay) finishPending() {
	for _, p := range x.pending {
		if !p.counted {
			x.report.Coverage.incomplete("missing_reservation")
			x.count(p)
		}
		x.missing()
	}
	clear(x.pending)
}

func (x *replay) begin(h history.Header) {
	x.finishSegment()
	c := &x.report.Coverage
	first := x.header.InstanceID == ""
	if first || x.header.InstanceID != h.InstanceID || x.header.KeyEpoch != h.KeyEpoch {
		if !first {
			x.finishPending()
			c.incomplete("multiple_key_epochs")
		}
		for _, s := range x.sims {
			s.reset(h.RouteCapacity)
		}
		x.last, x.elapsed, x.drops = 0, 0, 0
		if h.Segment != 1 {
			c.incomplete("history_rotated")
		}
	} else if h.Segment != x.header.Segment+1 {
		c.incomplete("segment_gap")
	}
	if !h.Sealed {
		c.incomplete("unsealed_segment")
	}
	if h.Dropped > x.drops {
		c.Dropped += h.Dropped - x.drops
		x.drops = h.Dropped
		c.incomplete("dropped_events")
	}
	if !first && x.header.RulesHash != h.RulesHash && x.opts.Base == nil {
		c.incomplete("multiple_baselines")
	}
	x.header = h
	if x.opts.Base == nil {
		x.policies[0] = h.D10
	}
	if first && len(x.sims) == 2 {
		x.report.Changes = diff(x.policies[0], x.policies[1])
	}
	x.ambiguous = nil
	known := map[string]bool{}
	for _, o := range h.D10.Overrides {
		known[o.PathPrefix] = true
	}
	for i := range x.sims {
		p := x.policies[i]
		if p.InspectionVersion != h.D10.InspectionVersion {
			c.incomplete("inspection_semantics_changed")
		}
		if p.CollectionHash != h.D10.CollectionHash {
			c.incomplete("collection_keys_changed")
		}
		if p.ExemptionHash != h.D10.ExemptionHash {
			c.incomplete("exemptions_changed")
		}
		for _, o := range p.Overrides {
			if !known[o.PathPrefix] {
				x.ambiguous = append(x.ambiguous, o.PathPrefix)
			}
		}
	}
}

func (x *replay) count(p *pending) {
	var outcomes [2]Outcome
	for i, s := range x.sims {
		a := &p.admissions[i]
		outcomes[i] = Outcome{Action: a.decision.Action, Warning: a.decision.Warning, RouteLimited: a.denial.Kind != "", CrossRoute: a.cross}
		s.total.count(p.request.Client, outcomes[i])
		p.route.tallies[i].count(p.request.Client, outcomes[i])
	}
	p.counted = true
	if x.opts.OnDecision != nil {
		x.opts.OnDecision(p.sequence, outcomes[0], outcomes[1])
	}
}

func (x *replay) missing() {
	x.report.Coverage.Missing++
	x.report.Coverage.incomplete("missing_responses")
}

func (x *replay) start(e history.Event, now time.Time) *pending {
	r := e.Request
	c := &x.report.Coverage
	x.report.Observed.Requests++
	if r.RouteAllowanceApplied {
		c.RouteAllowanceRequests++
		c.incomplete("temporary_route_allowance")
	}
	if r.Source == history.Unmapped {
		c.Unmapped++
	}
	for _, prefix := range x.ambiguous {
		if r.Source == history.Unmapped || r.Source == history.Override && strings.HasPrefix(prefix, r.Route) {
			c.incomplete("unresolved_route_override")
			break
		}
	}
	// Labels can coincide (including "unmapped"). Only the captured ID
	// identifies the route whose budget was charged.
	route := x.routes[r.RouteID]
	if route == nil {
		route = &routeStats{RouteImpact: RouteImpact{RouteID: r.RouteID, RouteTemplate: r.Route, MappingSource: r.Source}}
		route.tallies[0].impact = &route.Baseline
		if x.report.Candidate != nil {
			route.Candidate = &Impact{}
			route.tallies[1].impact = route.Candidate
		}
		x.routes[r.RouteID] = route
	}
	route.ObservedRequests++
	p := &pending{request: r, sequence: e.Sequence, route: route}
	for i, s := range x.sims {
		p.admissions[i] = s.admit(r, x.policies[i].Budget(), x.header.PlanTTL, now)
	}
	x.pending[e.RequestID] = p
	return p
}

func (x *replay) visit(e history.Event) error {
	c := &x.report.Coverage
	if e.Sequence <= x.last || e.Monotonic < x.elapsed {
		return history.ErrInvalid
	}
	if e.Sequence != x.last+1 {
		c.incomplete("sequence_gap")
	}
	x.last, x.elapsed = e.Sequence, e.Monotonic
	now := x.header.Started.Add(e.Monotonic)
	if e.Degraded {
		c.incomplete("degraded_admission")
	}
	p := x.pending[e.RequestID]
	if e.Type == history.RequestAdmit {
		if p != nil {
			return history.ErrInvalid
		}
		p = x.start(e, now)
		if p.request.Ledger {
			return nil
		}
	} else if p == nil {
		c.incomplete("orphan_event")
		return nil
	}
	switch e.Type {
	case history.RequestAdmit, history.LedgerReserve:
		if p.counted {
			return history.ErrInvalid
		}
		if e.Type == history.LedgerReserve {
			for i, s := range x.sims {
				if err := s.reserve(&p.admissions[i], p.request, now, e.RequestID); err != nil {
					return err
				}
			}
		}
		x.count(p)
		// Only retire an observed refusal immediately if neither policy
		// could use a response. Otherwise await real metering facts, even
		// when the recorded decision disagrees with them.
		if e.Action != enforce.ActionAllow {
			for i := range x.sims {
				if p.admissions[i].decision.Action == enforce.ActionAllow {
					return nil
				}
			}
			delete(x.pending, e.RequestID)
		}
	case history.LedgerSettle:
		if p.settled || !p.request.Ledger {
			return history.ErrInvalid
		}
		p.settled, p.records = true, e.Records
		for i, s := range x.sims {
			if err := s.settle(&p.admissions[i], now, e.Records); err != nil {
				return err
			}
		}
	case history.ResponseObserve:
		if !p.counted {
			c.incomplete("missing_reservation")
			x.count(p)
		}
		if p.request.Ledger && !p.settled {
			c.incomplete("missing_settlement")
		}
		if p.settled && p.records != e.Response.Records {
			return history.ErrInvalid
		}
		if err := x.response(p, now, e.Response); err != nil {
			return err
		}
		delete(x.pending, e.RequestID)
	}
	return nil
}

func (x *replay) response(p *pending, now time.Time, v *history.Response) error {
	if v.Status == 0 {
		x.missing()
		return nil
	}
	if v.Truncated || v.Skipped {
		x.report.Coverage.incomplete("partial_inspection")
	}
	o := &x.report.Observed
	if o.Records > math.MaxInt64-int64(v.Records) || o.Bytes > math.MaxInt64-v.Bytes {
		return history.ErrInvalid
	}
	o.Responses++
	o.Records += int64(v.Records)
	o.Bytes += v.Bytes
	var delivered [2]Delivery
	for i, s := range x.sims {
		delivered[i] = s.observe(&p.admissions[i], p.request, now, v, p.route.tallies[i].impact)
	}
	if x.opts.OnDelivery != nil {
		x.opts.OnDelivery(p.sequence, delivered[0], delivered[1])
	}
	// Count the actual additional requests permitted, without netting away
	// exposure on one route against newly restricted data on another.
	if len(x.sims) == 2 && p.admissions[0].decision.Action != enforce.ActionAllow && p.admissions[1].decision.Action == enforce.ActionAllow {
		x.report.AdditionalRecords += int64(v.Records)
		x.report.AdditionalBytes += v.Bytes
		p.route.AdditionalRecords += int64(v.Records)
		p.route.AdditionalBytes += v.Bytes
	}
	return nil
}
