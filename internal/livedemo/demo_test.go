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
	if resp.StatusCode != http.StatusOK || v.DecoyIsolated < 3 || v.Mode != enforce.ModeEnforce || v.Disrupted == nil || *v.Disrupted != 0 || len(v.ActiveBlocks) != 1 || v.ActiveBlocks[0].Ref != "Worker_2" {
		t.Fatal("missing live burst results")
	}
	cancel()
	if _, err = io.Copy(io.Discard, stream.Body); err != nil {
		t.Error(err)
	}
}
