// Package observability exposes bounded process-local counters in Prometheus text format.
package observability

import (
	"bytes"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/0xauditx/trailglass/internal/engine"
	"github.com/0xauditx/trailglass/internal/state"
)

var limits = [...]time.Duration{time.Microsecond, 5 * time.Microsecond, 10 * time.Microsecond, 25 * time.Microsecond, 50 * time.Microsecond, 100 * time.Microsecond, 500 * time.Microsecond, time.Millisecond, 5 * time.Millisecond, 10 * time.Millisecond, 100 * time.Millisecond, time.Second}
var classes = [...][2]string{
	{"D01", "behavioral_anomaly"}, {"D02", "verified_information_flow"}, {"D02", "marker_fanout_warning"},
	{"D03", "tripwire_observation"}, {"D03", "confirmed_policy_violation"}, {"D04", "intel_context"},
}

type Metrics struct {
	mu                     sync.Mutex
	counters               state.Counters
	malformed, full, count uint64
	clients                int
	findings               [len(classes)]uint64
	buckets                [len(limits) + 1]uint64
	sum                    time.Duration
}

func (m *Metrics) Drop(reason string, n int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if n > 0 {
		switch reason {
		case "malformed":
			m.malformed += uint64(n)
		case "queue_full":
			m.full += uint64(n)
		}
	}
}

func (m *Metrics) Clients(n int) { m.mu.Lock(); defer m.mu.Unlock(); m.clients = n }
func (m *Metrics) Finding(f engine.Finding) {
	i := slices.Index(classes[:], [2]string{f.Detector, f.Kind})
	if i >= 0 {
		m.mu.Lock()
		m.findings[i]++
		m.mu.Unlock()
	}
}

func (m *Metrics) Update(c state.Counters) {
	m.mu.Lock()
	m.counters = c
	m.mu.Unlock()
}

func (m *Metrics) Observe(d time.Duration) {
	i, _ := slices.BinarySearch(limits[:], d)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.buckets[i]++
	m.count++
	m.sum += d
}

func (m *Metrics) render() []byte {
	m.mu.Lock()
	defer m.mu.Unlock()
	var b bytes.Buffer
	counter := func(name string) { fmt.Fprintf(&b, "# TYPE trailglass_%s counter\n", name) }
	c := m.counters
	counter("events_processed_total")
	fmt.Fprintf(&b, "trailglass_events_processed_total %d\n", c.EventsProcessed)
	counter("events_dropped_total")
	for i, v := range []uint64{c.DuplicatesDropped, m.malformed, m.full, c.UnscopableEvents} {
		fmt.Fprintf(&b, "trailglass_events_dropped_total{reason=%q} %d\n", []string{"duplicate", "malformed", "queue_full", "unscopable"}[i], v)
	}
	counter("findings_total")
	for i, p := range classes {
		fmt.Fprintf(&b, "trailglass_findings_total{detector=%q,classification=%q} %d\n", p[0], p[1], m.findings[i])
	}
	counter("marker_correlation_revocations_total")
	fmt.Fprintf(&b, "trailglass_marker_correlation_revocations_total %d\n", c.MarkerCorrelationRevocations)
	counter("evictions_total")
	for i, v := range []uint64{c.ActorEvictions, c.SessionEvictions, c.MarkerEvictions, c.TenantQuotaEvictions, c.AuditEvictions} {
		fmt.Fprintf(&b, "trailglass_evictions_total{kind=%q} %d\n", []string{"actor", "session", "marker", "tenant_quota", "audit"}[i], v)
	}
	const hist = "trailglass_event_processing_duration_seconds"
	fmt.Fprintf(&b, "# TYPE %s histogram\n", hist)
	var sum uint64
	for i, d := range limits {
		sum += m.buckets[i]
		fmt.Fprintf(&b, "%s_bucket{le=\"%g\"} %d\n", hist, d.Seconds(), sum)
	}
	fmt.Fprintf(&b, "%s_bucket{le=\"+Inf\"} %d\n%s_sum %g\n%s_count %d\n", hist, m.count, hist, m.sum.Seconds(), hist, m.count)
	fmt.Fprintf(&b, "# TYPE trailglass_active_sse_clients gauge\ntrailglass_active_sse_clients %d\n", m.clients)
	return b.Bytes()
}

func (m *Metrics) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.Write(m.render())
}
