package examples_test

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/0xauditx/trailglass/internal/event"
	"github.com/0xauditx/trailglass/internal/ingest"
)

// Exercise the shipped templates with representative formatter substitutions.
// This checks the parser contract without requiring proxy binaries in Go CI.
func TestGatewayTemplates(t *testing.T) {
	g := ingest.Gateway{Tenant: "lab", Key: make([]byte, 32)}
	for _, tc := range []struct {
		file   string
		parse  ingest.Parser
		values *strings.Replacer
	}{
		{"nginx/nginx.conf", g.ParseNginxLog, strings.NewReplacer(
			"$time_iso8601", "2026-01-01T00:00:00+00:00", "$request_id", "abc123",
			"$request_method", "GET", "$uri", "/tripwire/admin", "$status", "404",
			"$remote_addr", "192.0.2.10", "$upstream_http_x_session_ref", "s_demo",
			"$upstream_http_x_actor_ref", "-", "$upstream_http_x_workload_class", "human")},
		{"envoy/envoy.yaml", g.ParseEnvoyLog, strings.NewReplacer(
			"%START_TIME%", "2026-01-01T00:00:00.000Z", "%REQ(X-REQUEST-ID)%", "abc123",
			"%REQ(:METHOD)%", "GET", "%REQ_WITHOUT_QUERY(:PATH)%", "/tripwire/admin",
			"%RESPONSE_CODE%", "404", "%DOWNSTREAM_REMOTE_ADDRESS_WITHOUT_PORT%", "192.0.2.10",
			"%DYNAMIC_METADATA(trailglass:session_ref)%", "s_demo",
			"%DYNAMIC_METADATA(trailglass:actor_ref)%", "-",
			"%DYNAMIC_METADATA(trailglass:workload_class)%", "human")},
	} {
		t.Run(tc.file, func(t *testing.T) {
			data, err := os.ReadFile(tc.file)
			if err != nil {
				t.Fatal(err)
			}
			var line string
			fields := map[string]string{}
			for _, row := range strings.Split(string(data), "\n") {
				row = strings.TrimSpace(row)
				if strings.HasPrefix(row, "'") {
					line += strings.Trim(row, "';")
				}
				if key, val, ok := strings.Cut(row, `: "%`); ok {
					fields[key] = "%" + strings.TrimSuffix(val, `"`)
				}
			}
			if len(fields) != 0 {
				b, err := json.Marshal(fields)
				if err != nil {
					t.Fatal(err)
				}
				line = string(b)
			}
			v, err := tc.parse([]byte(tc.values.Replace(line)))
			if err != nil || v.Kind != event.Request || v.TrustLevel != "observed" ||
				v.EventID != "abc123" || v.RouteGroup != "tripwire_admin" || v.Method != "GET" ||
				v.Status != 404 || v.SessionRef != "s_demo" || v.ActorRef != "" ||
				v.WorkloadClass != "human" || !strings.HasPrefix(v.NetworkRef, "net_") {
				t.Fatal("gateway contract mismatch", err)
			}
		})
	}
}
