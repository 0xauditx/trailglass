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
	if len(report.Scenarios) != 6 {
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
