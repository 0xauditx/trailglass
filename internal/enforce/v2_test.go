package enforce

import (
	"bytes"
	"context"
	"testing"
	"time"
)

type rejectedNonce struct{ err error }

func (n rejectedNonce) Consume(context.Context, string, string, time.Time) (bool, error) {
	return n.err != nil, n.err
}

func TestRotatedChallengeAndFailedSpend(t *testing.T) {
	old, current := make([]byte, 32), bytes.Repeat([]byte{1}, 32)
	issuer, err := NewPoW(old, 12)
	if err != nil {
		t.Fatal(err)
	}
	token := issuer.Issue("tenant", "scope")
	answer := proof(token, 12)
	for _, store := range []NonceConsumer{rejectedNonce{}, rejectedNonce{context.DeadlineExceeded}, nil} {
		p, err := NewPoWWithStore(current, [][]byte{old}, 12, store)
		if err != nil {
			t.Fatal(err)
		}
		if p.Verify("tenant", "scope", token, answer) != (store == nil) {
			t.Fatal("invalid nonce admission")
		}
		next := p.Issue("tenant", "scope")
		if issuer.Verify("tenant", "scope", next, proof(next, 12)) {
			t.Fatal("still signing with previous key")
		}
	}
}

func TestV2Authority(t *testing.T) {
	for _, mode := range []Mode{ModeShadow, ModeChallenge, ModeEnforce} {
		if action, would := Resolve(mode, SimulatedWrite, false, true); action != ActionDecoyIsolate || would != action {
			t.Fatal("write isolation", mode)
		}
		for _, reason := range []string{PathSweepBlock, ExfilBlock, GraphQLBlock, MCPBatchBlock, MCPToolBudgetBlock} {
			action, would := Resolve(mode, reason, false, true)
			if would != ActionBlock || (action == ActionBlock) != (mode == ModeEnforce) {
				t.Fatal(mode, reason)
			}
		}
		for _, reason := range []string{PathSweepChallenge, MultiToolchain, ExfilChallenge, GraphQLAbuse, MCPAbuseChallenge} {
			if action, would := Resolve(mode, reason, false, false); action != ActionAllow || would != ActionAllow {
				t.Fatal("ineligible request challenged", mode, reason)
			}
			for _, passed := range []bool{false, true} {
				action, would := Resolve(mode, reason, true, passed)
				if (would == ActionChallenge) == passed || (action == ActionChallenge) != (mode != ModeShadow && !passed) {
					t.Fatal(mode, reason)
				}
			}
		}
	}
	b := NewBlocks(1)
	k := Target{Tenant: "tenant", Scope: Session, Ref: "session"}
	for i, reason := range []string{PathSweepBlock, GraphQLBlock, ExfilBlock} {
		ok, added := b.AddDetectedWithState(k, time.Minute, reason)
		if !ok || added != (i == 0) {
			t.Fatal("unexpected block transition")
		}
	}
}
