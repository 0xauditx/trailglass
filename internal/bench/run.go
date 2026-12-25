package bench

import (
	"encoding/json"
	"errors"
	"math"
	"runtime"
	"slices"
	"syscall"
	"time"

	"github.com/0xauditx/trailglass/internal/engine"
	"github.com/0xauditx/trailglass/internal/evidence"
	"github.com/0xauditx/trailglass/internal/policy"
	"github.com/0xauditx/trailglass/internal/state"
)

const Disclosure = "Observed result on synthetic dataset only; population-level production FPR is not established."

type Latency struct {
	P50 int64 `json:"p50"`
	P95 int64 `json:"p95"`
	P99 int64 `json:"p99"`
}

type Impact struct {
	Median float64 `json:"median"`
	P95    int     `json:"p95"`
	Worst  int     `json:"worst"`
}

type Result struct {
	Profile               string            `json:"profile"`
	Seed                  uint64            `json:"seed"`
	Sessions              int               `json:"sessions"`
	Batches               int               `json:"batches"`
	Events                int               `json:"events"`
	Elapsed               float64           `json:"elapsed_ms"`
	Throughput            float64           `json:"throughput_events_per_sec"`
	Latency               Latency           `json:"latency_us"`
	PeakRSS               float64           `json:"peak_rss_mib"`
	HeapAlloc             float64           `json:"heap_alloc_mib"`
	HeapInuse             float64           `json:"heap_inuse_mib"`
	Sys                   float64           `json:"sys_mib"`
	PolicyRecall          *float64          `json:"policy_recall"`
	PolicyPrecision       *float64          `json:"policy_precision"`
	SessionFPR            *float64          `json:"session_fpr"`
	LinkPrecision         *float64          `json:"link_precision"`
	LinkRecall            *float64          `json:"link_recall"`
	ContaminationRecall   *float64          `json:"contamination_recall"`
	ContaminationRetained *float64          `json:"contamination_retained_at_decision_time"`
	FalseRevocationRate   *float64          `json:"false_revocation_rate"`
	IncorrectProvisional  int               `json:"incorrect_provisional_links"`
	IncorrectActive       int               `json:"incorrect_active_links_at_decision_time"`
	Collateral            map[string]Impact `json:"collateral_impact"`
	Counters              state.Counters    `json:"counters"`
	Disclosure            string            `json:"disclosure"`
}

var thresholds = [...]int64{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 12, 15, 20, 25, 30, 40, 50, 60, 75, 100, 150, 200, 250, 500, 1000, 2000, 5000, 10000, 50000, 100000, 1000000, math.MaxInt64}

type histogram [len(thresholds)]int

func (h *histogram) add(d time.Duration) {
	i, _ := slices.BinarySearch(thresholds[:], (d.Nanoseconds()+999)/1000)
	h[i]++
}

func (h *histogram) percentile(n, p int) int64 {
	rank := (n*p + 99) / 100
	for i, b := range h {
		rank -= b
		if rank <= 0 {
			return thresholds[i]
		}
	}
	return 0
}

func ratio(a, b int) *float64 {
	if b == 0 {
		return nil
	}
	x := float64(a) / float64(b)
	return &x
}

type scores struct {
	good, bad, positive, negative                                            int
	links, expected, contaminated, detected, retained, revoked, falseRevoked int
	collateral                                                               map[string][]int
}

type decisions struct {
	sim         *policy.Simulation
	edges       map[string]evidence.EvidenceEdge
	provisional []link
}

func (d *decisions) sink() engine.Sink {
	// The engine survives batch boundaries. Its callbacks always address
	// the current batch, including revisions triggered by clock advancement.
	return engine.Sink{
		OnFinding: func(f engine.Finding) { d.sim.Sink().OnFinding(f) },
		OnPlan:    func(p engine.ContainmentPlan) { d.sim.Sink().OnPlan(p) },
		OnEdge: func(e evidence.EvidenceEdge) {
			d.edges[e.EdgeID] = e
			if e.State == evidence.Provisional {
				d.provisional = append(d.provisional, link{e.FromSessionRef, e.ToSessionRef, e.MarkerRef})
			}
		}}
}

func (s *scores) score(r *Result, b *batch, d decisions, e *engine.Engine, at time.Time) error {
	reports, err := d.sim.Reports(b.events, at, b.truth.EligibleForPolicy, policy.Synthetic)
	if err != nil {
		return err
	}
	for _, report := range reports {
		s.collateral[report.Strategy] = append(s.collateral[report.Strategy], report.KnownBenignAffected)
		if report.Strategy == policy.Qualified {
			s.good += report.KnownViolationAffected
			s.bad += report.KnownBenignAffected
		}
	}
	for _, label := range b.truth.EligibleForPolicy {
		if label == policy.Violation {
			s.positive++
		} else {
			s.negative++
		}
	}
	if b.truth.ExpectedLink.Marker != "" {
		s.expected++
	}
	for _, p := range d.provisional {
		if p != b.truth.ExpectedLink {
			r.IncorrectProvisional++
		}
	}
	// A published revocation is durable evidence of detection, even if a
	// saturated marker cache has since evicted the contaminated marker.
	revoked := map[string]bool{}
	for _, edge := range d.edges {
		switch edge.State {
		case evidence.Complete, evidence.Provisional:
			if (link{edge.FromSessionRef, edge.ToSessionRef, edge.MarkerRef}) != b.truth.ExpectedLink {
				r.IncorrectActive++
			} else if edge.State == evidence.Complete {
				s.links++
			}
		case evidence.Revoked:
			s.revoked++
			revoked[edge.MarkerRef] = true
			if !b.truth.ExpectedContamination[edge.MarkerRef] {
				s.falseRevoked++
			}
		}
	}
	for marker := range b.truth.ExpectedContamination {
		s.contaminated++
		if revoked[marker] {
			s.detected++
		}
		if status, _ := e.MarkerStatus(b.tenant, marker); status == evidence.Contaminated {
			s.retained++
		}
	}
	return nil
}

// Run times processing and clock advancement. The end_to_end profile
// includes canonical JSON encoding, parsing and validation. Generation and
// post-decision scoring are outside the timer for all three profiles.
func Run(profile string, sessions int, seed uint64) (Result, error) {
	r := Result{Profile: profile, Sessions: sessions, Seed: seed, Disclosure: Disclosure, Collateral: map[string]Impact{}}
	if sessions < 1 || profile != "core" && profile != "end_to_end" && profile != "saturation" {
		return r, errors.New("invalid benchmark profile or session count")
	}
	var h histogram
	var current decisions
	c := configuration(profile)
	e, err := engine.NewWithSink(c, current.sink())
	if err != nil {
		return r, err
	}
	s := scores{collateral: map[string][]int{}}
	var elapsed time.Duration
	for remaining := sessions; remaining > 0; {
		n := min(BatchSize, remaining)
		b := generate(seed, r.Batches, n)
		remaining -= n
		r.Batches++
		current = decisions{sim: policy.NewSimulation(), edges: map[string]evidence.EvidenceEdge{}}
		start := time.Now()
		for _, v := range b.events {
			before := time.Now()
			if profile == "end_to_end" {
				data, err := json.Marshal(v)
				if err != nil {
					return r, err
				}
				err = e.ProcessJSON(data)
				if err != nil {
					return r, err
				}
			} else if err := e.Process(v); err != nil {
				return r, err
			}
			h.add(time.Since(before))
			r.Events++
		}
		at := b.start.Add(90 * time.Second)
		e.AdvanceClock(at)
		elapsed += time.Since(start)
		if err = s.score(&r, b, current, e, at); err != nil {
			return r, err
		}
		start = time.Now()
		e.AdvanceClock(b.start.Add(45 * time.Minute))
		elapsed += time.Since(start)
	}
	r.Elapsed = float64(elapsed) / 1e6
	r.Throughput = float64(r.Events) / elapsed.Seconds()
	r.Latency = Latency{h.percentile(r.Events, 50), h.percentile(r.Events, 95), h.percentile(r.Events, 99)}
	r.PolicyRecall = ratio(s.good, s.positive)
	r.PolicyPrecision = ratio(s.good, s.good+s.bad)
	r.SessionFPR = ratio(s.bad, s.negative)
	r.LinkPrecision = ratio(s.links, s.links+r.IncorrectActive)
	r.LinkRecall = ratio(s.links, s.expected)
	r.ContaminationRecall = ratio(s.detected, s.contaminated)
	r.ContaminationRetained = ratio(s.retained, s.contaminated)
	r.FalseRevocationRate = ratio(s.falseRevoked, s.revoked)
	r.Counters = e.Counters()
	for k, a := range s.collateral {
		slices.Sort(a)
		n := len(a)
		r.Collateral[k] = Impact{float64(a[(n-1)/2]+a[n/2]) / 2, a[(95*n+99)/100-1], a[n-1]}
	}
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	const mib = 1 << 20
	r.HeapAlloc = float64(m.HeapAlloc) / mib
	r.HeapInuse = float64(m.HeapInuse) / mib
	r.Sys = float64(m.Sys) / mib
	var usage syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &usage); err != nil {
		return r, err
	}
	r.PeakRSS = float64(usage.Maxrss) / 1024
	if runtime.GOOS == "darwin" {
		r.PeakRSS /= 1024
	}
	return r, nil
}
