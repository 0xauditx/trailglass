package enforce

import (
	"fmt"
	"testing"
)

func TestDetectorRegistry(t *testing.T) {
	if len(detectors) != 11 {
		t.Fatalf("got %d detectors", len(detectors))
	}
	names := map[string]bool{}
	for i, entry := range detectors {
		id := fmt.Sprintf("D%02d", i+1)
		d, ok := LookupDetector(id)
		if !ok || d != entry.Detector || d.Name == "" || names[d.Name] {
			t.Fatalf("invalid registry entry %s: %+v", id, d)
		}
		names[d.Name] = true
		for _, reason := range entry.reasons {
			if DetectorForReason(reason) != d {
				t.Fatalf("%s: ambiguous live reason %s", id, reason)
			}
		}
	}
	for _, id := range []string{"", "d11", "D12", "D08 ", "untrusted"} {
		if _, ok := LookupDetector(id); ok {
			t.Errorf("unexpected detector %q", id)
		}
	}
}
