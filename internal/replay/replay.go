// Package replay orders an offline stream by ingestion time. Neither labels
// nor later observations are available to detector logic.
package replay

import (
	"cmp"
	"slices"
	"time"

	"github.com/0xauditx/trailglass/internal/config"
	"github.com/0xauditx/trailglass/internal/engine"
	"github.com/0xauditx/trailglass/internal/event"
	"github.com/0xauditx/trailglass/internal/policy"
)

type Result struct {
	engine.Snapshot
	Reports []policy.SimulationReport `json:"reports"`
}

// Run replays through the inclusive cutoff. A zero cutoff stops at the last
// observation, without silently flushing provisional evidence into the future.
func Run(c config.Config, events []event.Event, until time.Time, labels policy.Labels) (Result, error) {
	return RunWithSink(c, events, until, labels, engine.Sink{})
}

// RunWithSink also streams ordered revisions beyond the bounded audit tail.
func RunWithSink(c config.Config, events []event.Event, until time.Time, labels policy.Labels, out engine.Sink) (Result, error) {
	simulation := policy.NewSimulation()
	sink := simulation.Sink()
	finding, plan := sink.OnFinding, sink.OnPlan
	if out.OnFinding != nil {
		sink.OnFinding = func(f engine.Finding) { finding(f); out.OnFinding(f) }
	}
	if out.OnPlan != nil {
		sink.OnPlan = func(p engine.ContainmentPlan) { plan(p); out.OnPlan(p) }
	}
	sink.OnEdge = out.OnEdge
	e, err := engine.NewWithSink(c, sink)
	if err != nil {
		return Result{}, err
	}
	var stream []event.Event
	for _, v := range events {
		if until.IsZero() || !v.ObservedAt.After(until) {
			stream = append(stream, v)
		}
	}
	slices.SortStableFunc(stream, func(a, b event.Event) int {
		return cmp.Or(a.ObservedAt.Compare(b.ObservedAt), cmp.Compare(a.Sequence, b.Sequence), cmp.Compare(a.TenantRef, b.TenantRef), cmp.Compare(a.EventID, b.EventID))
	})
	// Compact the private copy using the same bounded dedup decision as
	// detection. An ignored duplicate must not expand the network population.
	accepted := stream[:0]
	var clock time.Time
	for _, v := range stream {
		if v.ObservedAt.After(clock) {
			clock = v.ObservedAt
			e.AdvanceClock(clock)
		}
		before := e.Counters().EventsProcessed
		if err := e.Process(v); err != nil {
			return Result{}, err
		}
		if e.Counters().EventsProcessed != before {
			accepted = append(accepted, v)
		}
	}
	if !until.IsZero() {
		e.AdvanceClock(until)
	}
	s := e.Snapshot()
	reports, err := simulation.Reports(accepted, s.Watermark, labels, policy.Historical)
	if err != nil {
		return Result{}, err
	}
	return Result{s, reports}, nil
}
