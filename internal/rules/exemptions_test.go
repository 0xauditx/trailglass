package rules

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestExemptionValidation(t *testing.T) {
	files := defaults(t)
	f := files["behaviors.json"]
	original := f.Data
	compile := func(entries ...Exemption) (*Snapshot, error) {
		data, err := json.Marshal(entries)
		if err != nil {
			t.Fatal(err)
		}
		f.Data = bytes.Replace(original, []byte(`"exemptions": []`), append([]byte(`"exemptions": `), data...), 1)
		return Compile(files)
	}
	good := Exemption{ID: "ci-export", Reason: "approved export", Detectors: []string{"D01", "D02", "D04", "D05", "D07", "D08", "D09", "D10", "D11"}, Paths: []string{"/a", "/b/*"}}
	if _, err := compile(good); err != nil {
		t.Fatal(err)
	}
	if _, err := compile(good, good); err == nil {
		t.Fatal("duplicate ID")
	}
	var many []Exemption
	for i := range 129 {
		x := good
		x.ID = fmt.Sprintf("job%d", i)
		many = append(many, x)
	}
	if _, err := compile(many[:128]...); err != nil {
		t.Fatal(err)
	}
	if _, err := compile(many...); err == nil {
		t.Fatal("accepted too many exemptions")
	}
	for _, bad := range []string{"D03", "D06", "D00", "D12", "d10", "D1", "*", ""} {
		x := good
		x.Detectors = []string{"D10", bad}
		if _, err := compile(x); err == nil {
			t.Errorf("accepted detector %q", bad)
		}
	}
	for _, p := range []string{"", "*", "/*", "/a*", "/a/*/b", "/a//b", "/a/../b", "/a?x", "/a/%2e", "/a\\b"} {
		x := good
		x.Paths = []string{p}
		if _, err := compile(x); err == nil {
			t.Errorf("accepted path %q", p)
		}
	}
	for i, edit := range []func(*Exemption){
		func(x *Exemption) { x.ID = "" }, func(x *Exemption) { x.ID = "bad id" },
		func(x *Exemption) { x.Reason = " " }, func(x *Exemption) { x.Reason = strings.Repeat("字", 257) },
		func(x *Exemption) { x.Detectors = nil }, func(x *Exemption) { x.Detectors = []string{"D10", "D10"} },
		func(x *Exemption) { x.Paths = nil }, func(x *Exemption) { x.Paths = nil; x.SourceCIDRs = []string{"0.0.0.0/0"} },
		func(x *Exemption) { x.SourceCIDRs = []string{"192.0.2.0/33"} },
		func(x *Exemption) { x.Methods = []string{"*"} }, func(x *Exemption) { x.WorkloadClasses = []string{""} },
		func(x *Exemption) { x.ExpiresAt = "tomorrow" },
	} {
		x := good
		edit(&x)
		if _, err := compile(x); err == nil {
			t.Errorf("accepted invalid exemption case %d", i)
		}
	}
}

func TestExemptionSnapshotAndExpiry(t *testing.T) {
	files := defaults(t)
	f := files["behaviors.json"]
	f.Data = bytes.Replace(f.Data, []byte(`"exemptions": []`), []byte(`"exemptions": [
 {"id":"job","reason":"scheduled","detectors":["D11"],"methods":["POST"],"source_cidrs":["2001:db8::/32"],"workload_classes":["batch"],"paths":["/mcp/*"],"expires_at":"2026-01-01T01:00:00+01:00"},
 {"id":"next","reason":"overlap","detectors":["D10"],"paths":["/mcp/test"]}
 ]`), 1)
	pack, err := Compile(files)
	if err != nil {
		t.Fatal(err)
	}
	x := pack.Behaviors().Exemptions[0]
	x.Detectors[0], x.SourceCIDRs[0], x.Paths[0], x.WorkloadClasses[0], x.Methods[0] = "", "", "", "", ""
	cutoff := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		offset       time.Duration
		id, detector string
	}{{-1, "job", "D11"}, {-1, "job", "D11"}, {0, "next", "D10"}} {
		id, detectors := pack.MatchExemption(netip.MustParseAddr("2001:db8::1"), "POST", "/mcp/test", "batch", cutoff.Add(tc.offset))
		if id != tc.id || !slices.Equal(detectors, []string{tc.detector}) {
			t.Fatal("unexpected match", id, detectors)
		}
		detectors[0] = ""
	}
	if pack.Behaviors().Exemptions[0].SourceCIDRs[0] == "" {
		t.Fatal("mutable CIDRs")
	}
}
