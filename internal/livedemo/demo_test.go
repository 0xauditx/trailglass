package livedemo

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/live"
)

func TestBurst(t *testing.T) {
	var out strings.Builder
	if err := run(t.Context(), "", &out); err != nil {
		t.Fatal(err)
	}
	if strings.Count(out.String(), "PASS  ") != 10 || !strings.Contains(out.String(), "10/10 passed") || !strings.Contains(out.String(), "0 disruptions") || !strings.Contains(out.String(), "0 degraded") {
		t.Fatal(out.String())
	}
}

type startup chan string

func (s startup) Write(p []byte) (int, error) {
	if addr, ok := strings.CutPrefix(string(p), "Live War-Room "); ok {
		s <- strings.Fields(addr)[0]
	}
	return len(p), nil
}

func TestInteractiveStartupShutdown(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	ready, done := make(startup, 1), make(chan error, 1)
	go func() { defer close(done); done <- run(ctx, local, ready) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	var addr string
	select {
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	case err := <-done:
		t.Fatalf("demo ended early: %v", err)
	case addr = <-ready:
	}
	if !strings.HasPrefix(addr, "http://127.0.0.1:") {
		t.Fatal("expected loopback console")
	}
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{}}
	defer client.CloseIdleConnections()
	stream, err := client.Get(addr + "api/live/events")
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Body.Close()
	// Wait for two ticks after the initial refresh, then keep the
	// connection open across shutdown to exercise subscriber cleanup.
	const event = "data: refresh\n\n"
	const updates = event + event + event
	b := make([]byte, len(updates))
	if _, err = io.ReadFull(stream.Body, b); err != nil || string(b) != updates {
		t.Fatal("live event stream", err)
	}
	resp, err := client.Get(addr + "api/live/snapshot")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var v struct {
		live.LiveSnapshot
		Disrupted *uint64 `json:"known_benign_disrupted"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&v); err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK || v.DecoyIsolated < 3 || v.Mode != enforce.ModeEnforce || v.Disrupted == nil || *v.Disrupted != 0 || v.Degraded != 0 || v.PoWSolved != 2 || v.Counters["d10_records_inspected"] < 500 {
		t.Fatal("missing live burst results")
	}
	for _, id := range []string{"D05", "D06", "D08", "D09", "D10"} {
		if v.DetectorHits[id] == 0 {
			t.Errorf("no %s hits", id)
		}
	}
	blocks := map[string]string{}
	for _, b := range v.ActiveBlocks {
		blocks[b.Ref] = b.Reason
	}
	if len(blocks) != 4 || blocks["Worker_2"] != enforce.HoneySubmit || blocks["Scanner_Sweep"] != enforce.PathSweepBlock || blocks["Exfil_Client"] != enforce.ExfilBlock || blocks["GraphQL_Batch"] != enforce.GraphQLBlock {
		t.Fatalf("active blocks: %v", blocks)
	}
	baseline, err := client.Get(addr + "api/live/profile")
	if err != nil {
		t.Fatal(err)
	}
	defer baseline.Body.Close()
	var p live.ProfileSnapshot
	if err := json.NewDecoder(baseline.Body).Decode(&p); err != nil {
		t.Fatal(err)
	}
	routes := map[string]live.RouteProfile{}
	for _, r := range p.Routes {
		routes[r.RouteTemplate] = r
	}
	for _, route := range []string{products, profile, "/api/v1/customers", "/graphql"} {
		if r := routes[route]; r.Samples == 0 || r.MaxRecords == 0 || r.SkippedResponses != 0 {
			t.Errorf("missing or incomplete baseline for %s: %+v", route, r)
		}
	}
	if r := routes["/api/v1/customers"]; r.MaxRecords != 500 || r.MaxPages != 10 {
		t.Errorf("unexpected pagination baseline: %+v", r)
	}
	cancel()
	if _, err = io.Copy(io.Discard, stream.Body); err != nil {
		t.Error(err)
	}
}
