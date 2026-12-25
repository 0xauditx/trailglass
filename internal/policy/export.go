package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/0xauditx/trailglass/internal/engine"
	"github.com/0xauditx/trailglass/internal/event"
)

const (
	Canonical  = "canonical"
	Nginx      = "nginx"
	Envoy      = "envoy_rbac"
	Cloudflare = "cloudflare_waf"
	Webhook    = "webhook"
)

// Export emits review data only. No directives, destinations, request bodies
// or network addresses are inferred from an anonymized session reference.
func Export(format string, p engine.ContainmentPlan) ([]byte, error) {
	invalid := errors.New("invalid review plan")
	if !p.DryRun ||
		!p.RequiresApproval ||
		p.Revision < 1 ||
		len(p.EvidenceRefs) == 0 ||
		len(p.EvidenceRefs) > engine.MaxPlanEvidenceRefs ||
		len(p.ReasonCodes) == 0 ||
		len(p.ReasonCodes) > 256 ||
		p.State != "active" && p.State != "withdrawn" ||
		p.UpdatedAt.IsZero() ||
		p.UpdatedAt.Location() != time.UTC ||
		p.ExpiresAt.Location() != time.UTC ||
		!p.ExpiresAt.After(p.UpdatedAt) {
		return nil, invalid
	}
	for _, values := range [][]string{{p.PlanID, p.TenantRef, p.TargetRef, p.PolicyVersion}, p.EvidenceRefs, p.ReasonCodes} {
		for _, v := range values {
			if !event.ValidRef(v) {
				return nil, invalid
			}
		}
	}
	switch format {
	case Canonical:
		return json.Marshal(p)
	case Nginx:
		b, err := json.Marshal(p)
		if err != nil {
			return nil, err
		}
		return []byte(fmt.Sprintf("# dry-run review only | approval required\n# target_ref: <%s>\n# %s\n", p.TargetRef, b)), nil
	case Envoy, Cloudflare, Webhook:
		return json.Marshal(struct {
			Mode   string `json:"mode"`
			Format string `json:"format"`
			engine.ContainmentPlan
		}{"dry_run_review_only", format, p})
	default:
		return nil, errors.New("unknown review format")
	}
}
