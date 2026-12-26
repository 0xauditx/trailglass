package eval

import (
	"context"
	"fmt"

	"github.com/0xauditx/trailglass/internal/enforce"
)

// CompareReport keeps the observed outcomes in each mode. Only enforce
// determines the command's regression gate.
type CompareReport struct {
	Passed    bool   `json:"passed"`
	Shadow    Report `json:"shadow"`
	Challenge Report `json:"challenge"`
	Enforce   Report `json:"enforce"`
}

func RunCompare(ctx context.Context) (CompareReport, error) {
	var report CompareReport
	for _, run := range []struct {
		mode enforce.Mode
		dest *Report
	}{
		{enforce.ModeShadow, &report.Shadow},
		{enforce.ModeChallenge, &report.Challenge},
		{enforce.ModeEnforce, &report.Enforce},
	} {
		result, err := runMode(ctx, run.mode)
		if err != nil {
			return CompareReport{}, fmt.Errorf("%s: %w", run.mode, err)
		}
		*run.dest = result
	}
	report.Passed = report.Enforce.Passed
	return report, nil
}
