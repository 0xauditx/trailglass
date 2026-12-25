package bench

import (
	"crypto/rand"
	"errors"
	"strconv"
	"time"

	"github.com/0xauditx/trailglass/internal/event"
	"github.com/0xauditx/trailglass/internal/policy"
	"github.com/0xauditx/trailglass/internal/replay"
	"github.com/0xauditx/trailglass/pkg/marker"
)

type Demo struct {
	replay.Result
	Events []event.Event `json:"-"`
	CI     int           `json:"ci_qa"`
	Agents int           `json:"authorized_agents"`
}

// Authenticate each ephemeral marker, assigning a deterministic dataset alias
// to its reference. Neither random keys nor transport tokens enter the fixture.
func demoMarkers(tenant string) ([2]string, error) {
	var ids [2]string
	var keys [64]byte
	if _, err := rand.Read(keys[:]); err != nil {
		return ids, err
	}
	svc, err := marker.New(marker.Config{ActiveKeyID: "demo", SigningKeys: map[string][]byte{"demo": keys[:32]}, ReferenceKey: keys[32:]})
	if err != nil {
		return ids, err
	}
	aliases := map[string]string{}
	for i, alias := range []string{"mr_transfer", "mr_shared_cache"} {
		token, err := svc.Mint(tenant, "demo", 15*time.Minute, epoch)
		if err != nil {
			return ids, err
		}
		aliases[svc.Reference(token)] = alias
		checked, err := svc.Verify(token.Raw(), tenant, "demo", epoch.Add(time.Second))
		if err != nil {
			return ids, err
		}
		ids[i] = aliases[svc.Reference(checked)]
		if ids[i] != alias {
			return ids, errors.New("demo marker mismatch")
		}
	}
	return ids, nil
}

func EnterpriseDemo(seed uint64) (Demo, error) {
	b := newBatch(seed, 0, 1024)
	refs, err := demoMarkers(b.tenant)
	if err != nil {
		return Demo{}, err
	}
	var demo Demo
	var persons [6]session
	exits := b.rng.Perm(8)
	for i := 0; i < 1024; i++ {
		s := session{"office_" + strconv.Itoa(i), "exit_" + strconv.Itoa(exits[i%8]+1), "human"}
		switch {
		case i < 6:
			s.id = "Session_" + string(rune('A'+i))
			persons[i] = s
		case i < 30:
			s.workload = "ci_qa"
			demo.CI++
		case i < 42:
			s.workload = "authorized_agent"
			demo.Agents++
		case i < 60:
			s.workload = "retry"
		case i < 76:
			s.workload = []string{"link_preview", "monitoring"}[i%2]
		}
		b.browse(s)
	}
	a, target, c, d, e, f := persons[0], persons[1], persons[2], persons[3], persons[4], persons[5]
	b.flow(a, target, refs[0])
	b.progression(target)
	b.violation(target)
	b.add(target, event.Intel, "local_context", 0)
	b.fanout(c, refs[1], d, e, f)
	for _, s := range persons {
		b.add(s, event.Request, "api_read", 200)
	}
	demo.Result, err = replay.Run(configuration("core"), b.events, epoch.Add(70*time.Second), b.truth.EligibleForPolicy)
	if err != nil {
		return Demo{}, err
	}
	for i := range demo.Reports {
		demo.Reports[i].EvaluationMode = policy.Synthetic
	}
	demo.Events = b.events
	return demo, nil
}
