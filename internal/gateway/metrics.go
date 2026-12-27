package gateway

import (
	"fmt"
	"io"
	"net/http"
	"sync/atomic"
)

type observationResult int

const (
	accepted observationResult = iota
	duplicate
	unmatched
	expired
	invalid
	unauthorized
	conflict
	settling
	settlementError
	disabled
)

var results = [...]struct {
	name string
	code int
}{
	accepted:        {"accepted", 202},
	duplicate:       {"duplicate", 202},
	unmatched:       {"unmatched", 404},
	expired:         {"expired", 410},
	invalid:         {"invalid", 400},
	unauthorized:    {"unauthorized", 401},
	conflict:        {"conflict", 409},
	settling:        {"settling", 503},
	settlementError: {"settlement_error", 503},
	disabled:        {"disabled", 404},
}

type gatewayMetrics struct {
	expected, expired, rejections, evictions atomic.Uint64
	pending                                  atomic.Int64
	observations                             [len(results)]atomic.Uint64
}

func (s *Server) respond(w http.ResponseWriter, result observationResult) {
	s.metrics.observations[result].Add(1)
	w.WriteHeader(results[result].code)
}

type MetricsSnapshot struct {
	Expected, Expired, CapacityRejections, TerminalEvictions uint64
	Pending, Enabled                                         int64
	Observations                                             [len(results)]uint64
}

func (s *Server) MetricsSnapshot() MetricsSnapshot {
	m := &s.metrics
	v := MetricsSnapshot{
		Expected: m.expected.Load(), Expired: m.expired.Load(), Pending: m.pending.Load(),
		CapacityRejections: m.rejections.Load(), TerminalEvictions: m.evictions.Load(),
	}
	if !s.coord.RequestOnly() {
		v.Enabled = 1
	}
	for i := range results {
		v.Observations[i] = m.observations[i].Load()
	}
	return v
}

func (s *Server) WriteMetrics(w io.Writer) {
	v := s.MetricsSnapshot()
	sample := func(name, kind string, n any) {
		fmt.Fprintf(w, "# TYPE trailglass_gateway_%s %s\ntrailglass_gateway_%s %d\n", name, kind, name, n)
	}
	sample("observation_expected_total", "counter", v.Expected)
	fmt.Fprintln(w, "# TYPE trailglass_gateway_observations_total counter")
	for i, result := range results {
		fmt.Fprintf(w, "trailglass_gateway_observations_total{result=%q} %d\n", result.name, v.Observations[i])
	}
	sample("pending", "gauge", v.Pending)
	sample("pending_expired_total", "counter", v.Expired)
	sample("pending_capacity_rejections_total", "counter", v.CapacityRejections)
	sample("terminal_evictions_total", "counter", v.TerminalEvictions)
	sample("observation_enabled", "gauge", v.Enabled)
}
