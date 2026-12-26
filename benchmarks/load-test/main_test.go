package main

import (
	"testing"
	"time"
)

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
