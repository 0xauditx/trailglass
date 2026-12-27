package enforce

import "slices"

// Detector describes a closed vocabulary. PersistentTTL applies only to
// blocks. Challenges never install a restriction, even for these detectors.
type Detector struct {
	ID            string
	Name          string
	PersistentTTL bool
}

var detectors = [...]struct {
	Detector
	reasons []string
}{
	{Detector{"D01", "behavioral_anomaly", false}, []string{Progression}},
	{Detector{"D02", "information_flow", false}, []string{"marker_observed"}},
	{Detector{"D03", "policy_violation", true}, []string{Violation}},
	{Detector{"D04", "intel_context", false}, nil}, // Replay context only.
	{Detector{"D05", "object_sweep", true}, []string{Sweep, DeniedSweep}},
	{Detector{"D06", "honey_key", true}, []string{HoneyRoute, HoneySubmit, SimulatedWrite}},
	{Detector{"D07", "client_stack_mismatch", false}, []string{Mismatch}},
	{Detector{"D08", "path_sweep", true}, []string{PathSweepChallenge, PathSweepBlock}},
	{Detector{"D09", "multi_toolchain", false}, []string{MultiToolchain}},
	{Detector{"D10", "api_exfiltration", true}, []string{ExfilChallenge, ExfilBlock, GraphQLAbuse, GraphQLBlock}},
	{Detector{"D11", "mcp_guard", false}, []string{MCPBatchBlock, MCPToolBudgetBlock, MCPAbuseChallenge}},
}

func LookupDetector(id string) (Detector, bool) {
	for i := range detectors {
		if detectors[i].ID == id {
			return detectors[i].Detector, true
		}
	}
	return Detector{}, false
}

// DetectorForReason returns the zero value for non-detector policy decisions.
func DetectorForReason(reason string) Detector {
	if reason != "" {
		for i := range detectors {
			if slices.Contains(detectors[i].reasons, reason) {
				return detectors[i].Detector
			}
		}
	}
	return Detector{}
}

// D04 is replay-only.
const LiveDetectorCount = len(detectors) - 1

// LiveDetectorIDs excludes replay-only detectors from live hit counts.
func LiveDetectorIDs() []string {
	ids := make([]string, 0, len(detectors))
	for _, d := range detectors {
		if len(d.reasons) > 0 {
			ids = append(ids, d.ID)
		}
	}
	return ids
}
