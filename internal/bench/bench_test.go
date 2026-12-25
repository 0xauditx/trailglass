package bench

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/0xauditx/trailglass/internal/engine"
	"github.com/0xauditx/trailglass/internal/replay"
)

func TestEnterpriseDemoGolden(t *testing.T) {
	const path = "../../testdata/golden/enterprise-demo-42.json"
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := os.ReadFile("../../testdata/golden/enterprise-demo-42.jsonl.sha256")
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		d, err := EnterpriseDemo(42)
		if err != nil {
			t.Fatal(err)
		}
		h := sha256.New()
		enc := json.NewEncoder(h)
		for _, v := range d.Events {
			if err = enc.Encode(v); err != nil {
				t.Fatal(err)
			}
		}
		if hex.EncodeToString(h.Sum(nil)) != string(bytes.TrimSpace(digest)) {
			t.Fatal("non-deterministic input")
		}
		data, err := json.MarshalIndent(d, "", "  ")
		if err != nil || !bytes.Equal(append(data, '\n'), want) {
			t.Fatal("replay diverged", err)
		}
		if len(d.Plans) != 2 || !slices.Contains(d.Plans[1].ReasonCodes, "marker_corroboration") || d.Plans[1].TargetRef != "Session_B" || d.Counters.MarkerCorrelationRevocations != 1 ||
			d.Reports[0].KnownBenignAffected < 250 || d.Reports[2].KnownBenignAffected != 0 || d.Reports[2].KnownViolationAffected != 1 || d.Reports[0].ObservedSessions != 1024 || d.CI != 24 || d.Agents != 12 {
			t.Fatal(d.Reports)
		}
	}
}

func TestTruth(t *testing.T) {
	b := generate(1337, 0, BatchSize)
	if len(b.truth.EligibleForPolicy) != 3000 || len(b.truth.ExpectedContamination) != 46 {
		t.Fatal("distribution")
	}
	r, err := replay.Run(configuration("core"), b.events, b.start.Add(90*time.Second), nil)
	if err != nil {
		t.Fatal(err)
	}
	for id, detectors := range b.truth.ExpectedFinding {
		for _, detector := range detectors {
			if !slices.ContainsFunc(r.Findings, func(f engine.Finding) bool {
				return f.SessionRef == id && f.Detector == detector && f.State != "retracted" && f.State != "provisional"
			}) {
				t.Fatal(id, detector)
			}
		}
	}
}

func TestProfiles(t *testing.T) {
	for _, p := range []string{"core", "end_to_end", "saturation"} {
		r, err := Run(p, 3001, 42)
		if err != nil || r.Batches != 2 || r.Counters.EventsProcessed != uint64(r.Events) || *r.PolicyRecall != 1 || *r.PolicyPrecision != 1 || *r.SessionFPR != 0 || *r.LinkRecall != 1 || r.IncorrectActive != 0 || r.IncorrectProvisional != 46 || *r.FalseRevocationRate != 0 || *r.ContaminationRecall != 1 {
			t.Fatal(r, err)
		}
		if p == "saturation" {
			if r.Counters.SessionEvictions == 0 || r.Counters.MarkerEvictions == 0 || *r.ContaminationRetained >= 1 {
				t.Fatal(r.Counters)
			}
		} else if *r.ContaminationRetained != 1 {
			t.Fatal("contamination")
		}
	}
}
