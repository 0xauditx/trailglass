package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestFileLoad(t *testing.T) {
	o := options{duration: 150 * time.Millisecond, concurrency: 1, streams: 1, stateDir: t.TempDir()}
	out, err := run(o)
	if err != nil {
		t.Fatal(err)
	}
	if out.Store != "file" || len(out.Results) != 5 {
		t.Fatalf("unexpected file workload: %+v", out)
	}
	entries, err := os.ReadDir(o.stateDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("leftover state: %v", entries)
	}
	o.storeURL = "redis://127.0.0.1"
	if _, err := run(o); err == nil || !strings.Contains(err.Error(), "--state-dir and --store-url") {
		t.Fatalf("expected conflicting store flags, got %v", err)
	}
}

func TestLoadSmoke(t *testing.T) {
	out, err := run(options{duration: 200 * time.Millisecond, concurrency: 2, streams: 4})
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Results) != 5 || out.JSONBytes < 4800 || out.JSONBytes > 5200 || out.GzipBytes >= out.JSONBytes {
		t.Fatalf("unexpected workload: %+v", out)
	}
	for i, r := range out.Results {
		if r.Requests == 0 || r.RPS <= 0 || r.P50 <= 0 || r.P95 < r.P50 || r.P99 < r.P95 || r.Heap <= 0 || r.Sys < r.Heap || r.Skips != 0 || i > 0 && r.Records < customers*r.Requests {
			t.Fatalf("invalid result: %+v", r)
		}
	}
}

func TestDenialDiagnostics(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTooManyRequests) }))
	defer s.Close()
	client := s.Client()
	client.Timeout = time.Second
	_, streamErr := openStream(t.Context(), client, s.URL, 0)
	requestErr := request(t.Context(), client, s.URL, "identity", "reader", make([]byte, 10), nil)
	for _, err := range []error{streamErr, requestErr} {
		if err == nil || !strings.Contains(err.Error(), "429 Too Many Requests") || strings.Contains(err.Error(), "EOF") {
			t.Fatal(err)
		}
	}
}
