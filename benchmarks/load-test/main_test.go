package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestEnforceRecovery(t *testing.T) {
	// Use the shortest window the production rule compiler accepts. The
	// fourth admission proves recovery from the third exhausted window.
	for _, store := range []string{"memory", "file"} {
		t.Run(store, func(t *testing.T) {
			o := options{enforceRecovery: true, budgetWindow: time.Second, duration: 4200 * time.Millisecond, concurrency: 4}
			if store == "file" {
				o.stateDir = t.TempDir()
				// Avoid false timeout flakes when parallel package tests share disk fsyncs.
				o.admissionTimeout = time.Second
			}
			out, err := run(o)
			if err != nil {
				t.Fatal(err)
			}
			r := out.Recovery
			if out.Store != store || len(out.Results) != 0 || r == nil || r.Recoveries < 3 ||
				r.ActiveBlocks != 0 || r.Degraded != 0 || r.StoreErrors != 0 || r.SettlementErrors != 0 || r.ObservationDrops != 0 {
				t.Fatal("incorrect recovery summary", r)
			}
			if f := r.Flows[0]; f.OK != r.Recoveries+1 || f.OriginHits != f.OK || f.Limited < r.Recoveries {
				t.Fatal("incorrect drainer results", f)
			}
			for _, f := range r.Flows[1:] {
				if f.OK < 3 || f.Limited != 0 || f.OriginHits != f.OK {
					t.Fatal("control traffic disrupted", f)
				}
			}
			if store == "file" {
				if entries, err := os.ReadDir(o.stateDir); err != nil || len(entries) != 0 {
					t.Fatal("temporary state left behind", err)
				}
			}
		})
	}
}

func TestEnforceRecoveryValidation(t *testing.T) {
	for _, o := range []options{
		{concurrency: 2, duration: 4 * time.Second, budgetWindow: time.Second},
		{concurrency: 3, duration: 3 * time.Second, budgetWindow: time.Second},
		{concurrency: 3, duration: 4 * time.Second, budgetWindow: 250 * time.Millisecond},
	} {
		o.enforceRecovery = true
		if _, err := run(o); err == nil {
			t.Fatal("accepted invalid recovery configuration")
		}
	}
}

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
