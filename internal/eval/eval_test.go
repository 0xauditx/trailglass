package eval

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestRun(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	report, err := Run(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Scenarios) != 7 {
		t.Fatalf("got %d scenarios", len(report.Scenarios))
	}
	for _, s := range report.Scenarios {
		if !s.Passed {
			t.Errorf("%s: %v", s.ID, s.Failures)
		}
	}
	if !report.Passed {
		t.FailNow()
	}
	a, b, c, d, e, f := report.Scenarios[0], report.Scenarios[1], report.Scenarios[2], report.Scenarios[3], report.Scenarios[4], report.Scenarios[5]
	if a.RequestsSent != 50 || a.OriginHits != 24 || a.Challenged != 15 || a.BlockedAtRequest != 40 || a.Blocked != 11 || !a.DynamicIPRemediated || a.TimeToBlockMS <= 0 {
		t.Errorf("path sweep: %+v", a)
	}
	if b.RequestsSent != 5 || b.Challenged == 0 || !b.ProxyMITMSuspected || !b.JA4CContradiction {
		t.Errorf("tool families: %+v", b)
	}
	if c.RequestsSent != 22 || c.OriginHits != 10 || c.OriginRecords != 500 || c.RecordsAttempted != 1000 || c.RecordsDelivered != 500 || c.RecordsPrevented != 500 || c.RecordsInspected != 500 || !c.ResponseWebhook {
		t.Errorf("pagination: %+v", c)
	}
	if d.OriginHits != 1 || d.BatchOriginHits == nil || *d.BatchOriginHits != 0 || !d.BodyPreserved || d.Challenged != 1 || d.Blocked != 1 {
		t.Errorf("graphql: %+v", d)
	}
	if e.OriginHits != 0 || e.RequestsSent != 2 || !e.CrossWorkerEdge {
		t.Errorf("canary: %+v", e)
	}
	if f.RequestsSent != 27 || f.OriginHits != 27 || f.OriginRecords != 783 || f.Benign == nil || f.BenignDisrupted != 0 || f.FalsePositiveRate != 0 || f.P50MS <= 0 || f.P99MS < f.P50MS {
		t.Errorf("office: %+v", f)
	}
	data, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	for _, private := range []string{"tg_hk_", "tgpow1", "tgpass1", "@example.test", sweepIP, "sid="} {
		if strings.Contains(string(data), private) {
			t.Error("private fixture data in report")
		}
	}
}

func TestCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := Run(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
}

func TestRunCompare(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	report, err := RunCompare(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !report.Passed || report.Passed != report.Enforce.Passed {
		t.Fatal("enforce gate failed", report.Enforce.Scenarios)
	}
	for mode, r := range map[string]Report{"shadow": report.Shadow, "challenge": report.Challenge, "enforce": report.Enforce} {
		if len(r.Scenarios) != 7 {
			t.Fatalf("%s: got %d scenarios", mode, len(r.Scenarios))
		}
		for _, s := range r.Scenarios {
			if !s.Passed {
				t.Errorf("%s %s: %v", mode, s.ID, s.Failures)
			}
		}
		p, d, b := r.Scenarios[2], r.Scenarios[4], r.Scenarios[5]
		delivered, challenged, replay := 1000, 1, 1
		if mode == "enforce" {
			delivered, replay = 500, 0
		} else if mode == "shadow" {
			challenged = 0
		}
		m := r.Scenarios[6]
		wantStatus := 200
		if mode == "enforce" {
			wantStatus = 403
		}
		if m.ID != "S7" || m.Name != "D11 MCP Guard" || m.Benign == nil || m.BenignDisrupted != 0 || m.FalsePositiveRate != 0 || m.RequestsSent != 3 || m.OriginHits != 2+replay || m.Blocked != 1-replay || m.MCPStatus != wantStatus || m.MCPWebhook != (mode == "enforce") || m.RemediationDrops != 0 {
			t.Errorf("%s MCP: %+v", mode, m)
		}
		if p.OriginRecords != delivered || p.RecordsDelivered != delivered || p.RecordsPrevented != 1000-delivered || p.Challenged != challenged || p.Blocked != (1000-delivered)/50 || p.ResponseWebhook != (mode == "enforce") {
			t.Errorf("%s pagination: %+v", mode, p)
		}
		if d.WriteStatus != 201 || d.OriginHits != 0 || d.ReplayOriginHits != replay || d.TotalOriginHits != replay || d.RequestsSent != 2 {
			t.Errorf("%s decoy: %+v", mode, d)
		}
		if b.Benign == nil || b.BenignDisrupted != 0 || b.OriginHits != 27 || b.P50MS <= 0 {
			t.Errorf("%s benign traffic: %+v", mode, b)
		}
	}
}
