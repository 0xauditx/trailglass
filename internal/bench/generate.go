// Package bench produces synthetic telemetry. Only event.Event crosses into
// the engine. Truth is kept separately and consulted after each decision.
package bench

import (
	"math/rand/v2"
	"strconv"
	"time"

	"github.com/0xauditx/trailglass/internal/config"
	"github.com/0xauditx/trailglass/internal/event"
	"github.com/0xauditx/trailglass/internal/policy"
	"github.com/0xauditx/trailglass/internal/state"
)

const DefaultSeed = 42
const BatchSize = 3000

var epoch = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

type link struct{ From, To, Marker string }
type truth struct {
	ExpectedFinding       map[string][]string `json:"expected_finding"`
	ExpectedLink          link                `json:"expected_link"`
	ExpectedContamination map[string]bool     `json:"expected_contamination"`
	EligibleForPolicy     policy.Labels       `json:"eligible_for_policy"`
}

type batch struct {
	tenant string
	start  time.Time
	events []event.Event
	truth  truth
	rng    *rand.Rand
}

type session struct{ id, network, workload string }

func newBatch(seed uint64, index, n int) *batch {
	return &batch{tenant: "org_" + strconv.Itoa(index), start: epoch.Add(time.Duration(index) * time.Hour),
		events: make([]event.Event, 0, 4*n+200), rng: rand.New(rand.NewPCG(seed, uint64(index))),
		truth: truth{ExpectedFinding: map[string][]string{}, ExpectedContamination: map[string]bool{}, EligibleForPolicy: policy.Labels{}}}
}

func (b *batch) add(s session, kind, ref string, status int) {
	seq := len(b.events) + 1
	at := b.start.Add(time.Duration(seq) * time.Millisecond)
	v := event.Event{SchemaVersion: "1.0", Sequence: uint64(seq), EventID: "ev_" + strconv.Itoa(seq), TenantRef: b.tenant, EventTime: at, ObservedAt: at,
		Source: "synthetic", Kind: kind, TrustLevel: "verified", ActorRef: "actor_" + s.id, SessionRef: s.id, NetworkRef: s.network, WorkloadClass: s.workload}
	switch kind {
	case event.Request:
		v.TrustLevel = "observed"
		v.Method = "GET"
		v.RouteGroup = ref
		v.Status = status
		if ref == "api_write" {
			v.Method = "POST"
		}
	case event.Violation:
		v.PolicyRef = ref
		v.TrustLevel = "trusted"
	case event.Intel:
		v.IndicatorRef = ref
	case event.Issued:
		expiry := at.Add(15 * time.Minute)
		v.MarkerExpiresAt = &expiry
		fallthrough
	case event.Observed:
		v.MarkerRef = ref
	}
	b.events = append(b.events, v)
}

func (b *batch) browse(s session) {
	b.truth.EligibleForPolicy[state.Key{Tenant: b.tenant, ID: s.id}] = policy.Benign
	for i := 0; i < 4; i++ {
		route := []string{"static", "other", "api_read", "api_read"}[b.rng.IntN(4)]
		code := 200
		switch s.workload {
		case "retry":
			route = "api_read"
			code = []int{429, 503}[i%2]
		case "monitoring":
			route = "health"
		case "link_preview":
			route = "other"
		case "ci_qa", "authorized_agent":
			route = []string{"api_read", "api_write"}[b.rng.IntN(2)]
		}
		b.add(s, event.Request, route, code)
	}
}

func (b *batch) expect(s session, d string) {
	b.truth.ExpectedFinding[s.id] = append(b.truth.ExpectedFinding[s.id], d)
}

func (b *batch) progression(s session) {
	b.add(s, event.Request, "discovery", 200)
	b.add(s, event.Request, "config", 403)
	b.add(s, event.Request, "auth", 401)
	b.expect(s, "D01")
}

func (b *batch) violation(s session) {
	b.add(s, event.Violation, "enterprise_rule", 0)
	b.expect(s, "D03")
	b.truth.EligibleForPolicy[state.Key{Tenant: b.tenant, ID: s.id}] = policy.Violation
}

func (b *batch) flow(a, c session, ref string) {
	b.add(a, event.Issued, ref, 0)
	b.add(c, event.Observed, ref, 0)
	b.truth.ExpectedLink = link{a.id, c.id, ref}
	b.expect(c, "D02")
}

func (b *batch) fanout(issuer session, ref string, observers ...session) {
	b.add(issuer, event.Issued, ref, 0)
	for _, s := range observers {
		b.add(s, event.Observed, ref, 0)
	}
	b.truth.ExpectedContamination[ref] = true
	b.expect(observers[1], "D02")
}

func generate(seed uint64, index, n int) *batch {
	b := newBatch(seed, index, n)
	sessions := make([]session, n)
	// Cumulative rounding preserves an exact total on a partial last batch.
	cutoff := func(count int) int { return (count*n + BatchSize/2) / BatchSize }
	nat := func(i int) string { return "nat_" + strconv.Itoa(i%6) }
	for i := range sessions {
		s := session{"s_" + strconv.Itoa(i), "net_" + strconv.Itoa(i), "human"}
		switch {
		case i < cutoff(1800):
		case i < cutoff(2400):
			s.network = nat(b.rng.IntN(6))
		case i < cutoff(2650):
			s.workload = "ci_qa"
		case i < cutoff(2800):
			s.workload = "authorized_agent"
		case i < cutoff(2900):
			s.workload = "retry"
		case i < cutoff(2950):
			s.workload = []string{"link_preview", "monitoring"}[i%2]
		case i >= cutoff(2996):
			s.network = nat(i - cutoff(2996))
		}
		sessions[i] = s
		b.browse(s)
	}
	// Reuse ordinary readers as cache recipients, never add phantom sessions.
	for j, s := range sessions[cutoff(2950):cutoff(2996)] {
		b.fanout(s, "mr_cache_"+strconv.Itoa(j), sessions[2*j], sessions[2*j+1])
	}
	for j, s := range sessions[cutoff(2996):] {
		switch j {
		case 0:
			b.progression(s)
		case 1:
			b.violation(s)
		case 2:
			b.flow(sessions[cutoff(1800)-1], s, "mr_flow")
			b.violation(s)
		case 3:
			b.progression(s)
			b.violation(s)
			b.add(s, event.Intel, "local_context", 0)
			b.expect(s, "D04")
		}
	}
	// Replay some requests after the first decisions, including shared NAT peers.
	for i := cutoff(1800); i < cutoff(2400); i += 5 {
		b.add(sessions[i], event.Request, "api_read", 200)
	}
	for _, s := range sessions[cutoff(2996):] {
		b.add(s, event.Request, "api_read", 200)
	}
	return b
}

func configuration(profile string) config.Config {
	c := config.Default()
	c.MaxAuditRecords = 65536
	if profile == "saturation" {
		c.MaxActiveSessions = 512
		c.MaxActiveActors = 512
		c.MaxActiveMarkers = 32
		c.MaxDedupIDs = 2048
	}
	c.D04.Indicators = []config.Indicator{{IndicatorID: "local_context", SourceTitle: "Synthetic context", SourceURL: "https://example.invalid/context", License: "CC0", Confidence: .6, PublishedAt: epoch, ExpiresAt: epoch.AddDate(100, 0, 0)}}
	return c
}
