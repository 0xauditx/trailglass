package ingest

import "github.com/0xauditx/trailglass/internal/event"

// Authority is never a source of tenant identity.
func (g Gateway) ParseEnvoyLog(b []byte) (event.Event, error) {
	return g.parse(b, "envoy", "start_time", "method", "path", "response_code", "downstream_remote_address")
}
