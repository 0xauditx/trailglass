// Package enforce applies real-time policy. Replay plans never authorize traffic.
package enforce

type Mode string

const (
	ModeShadow    Mode = "shadow"
	ModeChallenge Mode = "challenge"
	ModeEnforce   Mode = "enforce"
)

func (m Mode) Valid() bool { return m == ModeShadow || m == ModeChallenge || m == ModeEnforce }

type Action string

const (
	ActionAllow        Action = "allow"
	ActionChallenge    Action = "challenge"
	ActionBlock        Action = "block"
	ActionDecoyIsolate Action = "decoy_isolate"
)
const (
	PathSweepChallenge = "path_sweep_velocity"
	PathSweepBlock     = "path_sweep_burst"
	MultiToolchain     = "multi_toolchain_burst"
	ExfilChallenge     = "api_exfiltration_warning"
	ExfilBlock         = "api_exfiltration_budget"
	GraphQLAbuse       = "graphql_abuse"
	GraphQLBlock       = "graphql_policy_block"
	MCPBatchBlock      = "mcp_batch_limit"
	MCPToolBudgetBlock = "mcp_tool_budget"
	MCPAbuseChallenge  = "mcp_tool_abuse"
	SimulatedWrite     = "decoy_simulated_write"
	Progression        = "behavioral_anomaly"
	Violation          = "confirmed_policy_violation"
	Sweep              = "bola_object_sweep"
	DeniedSweep        = "bola_unauthorized_sweep"
	HoneyRoute         = "honey_api"
	HoneySubmit        = "honey_key_submitted"
	Mismatch           = "client_stack_mismatch"
	Explicit           = "active_block"
	Unavailable        = "coordinator_unavailable"
)

// Resolve is the only mapping from verified evidence to live authority.
// The second result retains the enforce-mode decision for review.
func Resolve(mode Mode, reason string, eligible, passed bool) (action, would Action) {
	would = ActionAllow
	switch reason {
	case SimulatedWrite:
		return ActionDecoyIsolate, ActionDecoyIsolate
	case PathSweepBlock, ExfilBlock, GraphQLBlock, MCPBatchBlock, MCPToolBudgetBlock,
		Explicit, Violation, DeniedSweep, HoneySubmit, Unavailable:
		would = ActionBlock
	case HoneyRoute:
		would = ActionDecoyIsolate
	case Progression, Sweep, PathSweepChallenge, MultiToolchain, ExfilChallenge, GraphQLAbuse, MCPAbuseChallenge:
		if eligible && !passed {
			would = ActionChallenge
		}
	}
	if mode == ModeEnforce || mode == ModeChallenge && would != ActionBlock {
		return would, would
	}
	return ActionAllow, would
}
