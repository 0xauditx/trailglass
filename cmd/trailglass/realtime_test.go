package main

import (
	"context"
	"errors"
	"flag"
	"net/http"
	"testing"

	"github.com/0xauditx/trailglass/internal/config"
)

func TestRealtimeCommands(t *testing.T) {
	for _, name := range []string{"shield", "authorize"} {
		if err := run([]string{name, "--help"}); !errors.Is(err, flag.ErrHelp) {
			t.Fatal(err)
		}
	}
	for _, args := range [][]string{
		{"shield"}, {"shield", "--upstream", "file:///invalid"}, {"shield", "--tls-key", "alone"},
		{"shield", "--upstream", "http://127.0.0.1", "--console-listen", "0.0.0.0:0"},
		{"authorize", "--listen", "0.0.0.0:0"}, {"authorize", "--adapter", "other"},
		{"authorize", "--trusted-proxies", "invalid"}, {"authorize", "--mode", "invalid"},
	} {
		if err := run(args); !errors.Is(err, invalid) {
			t.Fatal(args, err)
		}
	}
}

func TestRealtimeShutdown(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := serveRealtime(ctx, &http.Server{Addr: "127.0.0.1:0"}, &http.Server{Addr: "127.0.0.1:0"}, &http.Server{Addr: ":0"}, config.DefaultRuntime()); err != nil {
		t.Fatal(err)
	}
}
