package observability

import (
	"github.com/0xauditx/trailglass/internal/engine"
	"github.com/0xauditx/trailglass/internal/state"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestLabels(t *testing.T) {
	m := new(Metrics)
	m.Finding(engine.Finding{Detector: "session_ref", Kind: "marker_ref"})
	m.Finding(engine.Finding{Detector: "D01", Kind: "behavioral_anomaly", SessionRef: "private_value"})
	m.Observe(time.Microsecond)
	m.Update(state.Counters{EventsProcessed: 1})
	m.Clients(2)
	m.Drop("queue_full", 3)
	w := httptest.NewRecorder()
	m.ServeHTTP(w, nil)
	s := w.Body.String()
	for _, v := range []string{"session_ref", "actor_ref", "network_ref", "marker_ref", "event_id", "private_value"} {
		if strings.Contains(s, v) {
			t.Fatal(v)
		}
	}
	for _, key := range regexp.MustCompile(`([a-z_]+)="`).FindAllStringSubmatch(s, -1) {
		switch key[1] {
		case "reason", "detector", "classification", "le", "kind":
		default:
			t.Fatal(key)
		}
	}
	for _, v := range []string{`reason="queue_full"} 3`, `le="+Inf"} 1`, "events_processed_total 1", "active_sse_clients 2", `classification="behavioral_anomaly"} 1`} {
		if !strings.Contains(s, v) {
			t.Fatal(v)
		}
	}
}
