package livedemo

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/evidence"
	"github.com/0xauditx/trailglass/internal/live"
)

func (d *demo) burst(parent context.Context, out io.Writer) error {
	ctx, cancel := context.WithTimeout(parent, 20*time.Second)
	defer cancel()
	blocked, checked := make(chan struct{}), make(chan struct{})
	scenarios := []func(context.Context) error{
		func(ctx context.Context) error {
			for round := 0; round < 6; round++ {
				if round == 5 {
					select {
					case <-ctx.Done():
						return ctx.Err()
					case <-blocked:
					}
				}
				for _, c := range office {
					if _, err := d.expect(ctx, c, 200, true); err != nil {
						d.disrupted.Add(1)
						return err
					}
				}
			}
			close(checked)
			return nil
		},
		d.replay,
		func(ctx context.Context) error {
			if err := d.sweep(ctx); err != nil {
				return err
			}
			close(blocked)
			return nil
		},
		d.browser,
		d.contamination,
		func(ctx context.Context) error {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-checked:
			}
			return d.unblock(ctx)
		},
	}
	results := make(chan error, len(scenarios))
	for _, scenario := range scenarios {
		go func() { results <- scenario(ctx) }()
	}
	var failure error
	for range scenarios {
		if err := <-results; err != nil && failure == nil {
			failure = err
			cancel()
		}
	}
	if failure != nil {
		return failure
	}
	if err := d.actions.Wait(ctx); err != nil {
		return err
	}
	snap := d.coord.Snapshot()
	if snap.Degraded != 0 || snap.Counters["invalid_events"] != 0 || snap.Counters["observation_drops"] != 0 || snap.DecoyIsolated != 2 || snap.PoWSolved != 1 || snap.Challenged != 2 || snap.Blocked != 14 || d.hits.Load() != d.expected.Load() {
		return errors.New("live decision or backend accounting mismatch")
	}
	if len(snap.ActiveBlocks) != 1 || snap.ActiveBlocks[0].Ref != "Worker_2" || snap.ActiveBlocks[0].Scope != enforce.Session || snap.ActiveBlocks[0].Reason != enforce.HoneySubmit || !linked(snap, "Worker_1", "Worker_2", evidence.Provisional) {
		return errors.New("expected a single honey-submit block and worker link")
	}
	if d.alerts.Load() != 2 || !d.receipt("generic", "Worker_2", "applied") || !d.receipt("generic", "Sweep", "applied") || !d.receipt("blockfile", "Worker_2", "applied") || !d.receipt("blockfile", "Sweep", "revoked") {
		return errors.New("incomplete webhook or blockfile receipts")
	}
	deny, err := os.ReadFile(d.blockfile)
	if err != nil {
		return err
	}
	if strings.Contains(string(deny), "Sweep") || !strings.Contains(string(deny), "Worker_2") {
		return errors.New("incorrect scoped blockfile after unblock")
	}
	_, err = fmt.Fprintf(out, `TRAILGLASS · LIVE SHIELD · loopback HTTP
PASS  Office NAT + CI + AI   %d/%d HTTP 200 · 0 disruptions
PASS  A  Honey-key replay    200 decoy → 403 block · 0 origin hits · workers linked
PASS  B  D05 object sweep    12 origin denials → 429 proof → session block
PASS  C  Browser recovery    14-bit proof → 303 pass cookie → 200 products
PASS  D  Cache fanout        %d link revoked · both readers allowed
PASS  E  Operator unblock    403 → 200 · Nginx entry removed
6/6 passed · %d origin hits · %d webhook deliveries · %d degraded
`, len(office)*6, len(office)*6, snap.Counters["marker_correlation_revocations"], d.hits.Load(), d.alerts.Load(), snap.Degraded)
	return err
}

func (d *demo) replay(ctx context.Context) error {
	key, err := d.issue(ctx, "Worker_1")
	if err != nil {
		return err
	}
	_, err = d.expect(ctx, call{session: "Worker_2", path: profile, key: key}, 403, false)
	return err
}

func (d *demo) sweep(ctx context.Context) error {
	for i := 1; i < 12; i++ {
		if err := d.get(ctx, "Sweep", users+strconv.Itoa(i), 403, true); err != nil {
			return err
		}
	}
	// Hold the last denial in flight. The object threshold is reached before
	// the denial threshold so the real engine first challenges, then blocks.
	last := make(chan error, 1)
	go func() { last <- d.get(ctx, "Sweep", users+"12", 403, true) }()
	select {
	case err := <-last:
		return errors.Join(errors.New("expected an in-flight origin denial"), err)
	case <-ctx.Done():
		return errors.Join(ctx.Err(), <-last)
	case <-d.waiting:
	}
	res, err := d.expect(ctx, call{session: "Sweep", path: users + "13"}, 429, false)
	close(d.release)
	if err := errors.Join(err, <-last); err != nil {
		return err
	}
	if res.header.Get("X-Trailglass-Challenge") == "" {
		return errors.New("missing D05 challenge")
	}
	for i := 14; i <= 25; i++ {
		if err := d.get(ctx, "Sweep", users+strconv.Itoa(i), 403, false); err != nil {
			return err
		}
	}
	snap := d.coord.Snapshot()
	var challenged, blocked bool
	for _, decision := range snap.RecentDecisions {
		if decision.TargetRef == "Sweep" && decision.DetectorID == "D05" && decision.Scope == enforce.Session {
			challenged = challenged || decision.Action == enforce.ActionChallenge
			blocked = blocked || (challenged && decision.Action == enforce.ActionBlock)
		}
	}
	if !blocked {
		return errors.New("missing D05 escalation")
	}
	return nil
}

func (d *demo) browser(ctx context.Context) error {
	for i := 1; i <= 12; i++ {
		if err := d.get(ctx, "Browser", users+strconv.Itoa(i), 200, true); err != nil {
			return err
		}
	}
	c := call{session: "Browser", path: users + "13"}
	res, err := d.expect(ctx, c, 429, false)
	if err != nil {
		return err
	}
	token := res.header.Get("X-Trailglass-Challenge")
	fields := strings.Split(token, ".")
	if len(fields) != 6 || fields[2] != "14" {
		return errors.New("unexpected browser challenge")
	}
	var solution string
	for i := 0; i < 1<<22; i++ {
		if i%1024 == 0 && ctx.Err() != nil {
			return ctx.Err()
		}
		candidate := strconv.Itoa(i)
		digest := sha256.Sum256([]byte(token + "." + candidate))
		if binary.BigEndian.Uint16(digest[:])>>2 == 0 {
			solution = candidate
			break
		}
	}
	if solution == "" {
		return errors.New("demo proof budget exceeded")
	}
	proof := url.Values{"token": {token}, "solution": {solution}, "return": {products}}
	verified, err := d.expect(ctx, call{session: "Browser", path: enforce.VerifyPath, proof: proof}, 303, false)
	if err != nil {
		return err
	}
	resp := http.Response{Header: verified.header}
	cookies := resp.Cookies()
	if len(cookies) != 1 || cookies[0].Name != "tg_pass" || !cookies[0].HttpOnly || verified.header.Get("Location") != products {
		return errors.New("missing signed pass cookie")
	}
	if _, err = d.expect(ctx, call{session: "Browser", path: products, pass: cookies[0]}, 200, true); err != nil {
		return err
	}
	// Retry the challenged object, proving the cookie changes the decision.
	c.pass = cookies[0]
	_, err = d.expect(ctx, c, 200, true)
	return err
}

func linked(s live.LiveSnapshot, from, to, state string) bool {
	for _, e := range s.Edges {
		if e.FromSessionRef == from && e.ToSessionRef == to && e.State == state {
			return true
		}
	}
	return false
}

func (d *demo) contamination(ctx context.Context) error {
	key, err := d.issue(ctx, "Cache")
	if err != nil {
		return err
	}
	ref := ""
	for _, decision := range d.coord.Snapshot().RecentDecisions {
		if decision.TargetRef == "Cache" && decision.Action == enforce.ActionDecoyIsolate {
			ref = decision.IssuedMarkerRef
		}
	}
	if ref == "" {
		return errors.New("missing cache marker issuance")
	}
	// Simulate a misconfigured cache by repeating a one-way tag of the
	// synthetic key on two real responses. A trusted response observer
	// reports the issued marker. Neither reader presents it as a credential.
	tag := evidence.ID(key)
	d.cacheTag.Store(tag)
	readers := []string{"Reader_1", "Reader_2"}
	for _, session := range readers {
		res, err := d.expect(ctx, call{session: session, path: products + "?cached"}, 200, true)
		if err != nil {
			return err
		}
		if res.header.Get("X-Demo-Cache-Tag") != tag {
			return errors.New("cache fixture mismatch")
		}
		decision := d.coord.Decide(ctx, live.RequestFacts{Tenant: tenant, SessionRef: session, MarkerValid: true, MarkerRef: ref})
		if decision.Action != enforce.ActionAllow || decision.DetectorID != "D02" {
			return errors.New("unexpected cache reader restriction")
		}
	}
	snap := d.coord.Snapshot()
	if snap.Counters["marker_correlation_revocations"] != 1 || !linked(snap, "Cache", "Reader_1", evidence.Revoked) {
		return errors.New("contaminated link not revoked")
	}
	for _, session := range readers {
		if err := d.get(ctx, session, profile, 200, true); err != nil {
			return err
		}
	}
	return nil
}

func (d *demo) receipt(adapter, target, state string) bool {
	for _, r := range d.actions.Receipts() {
		if r.Adapter == adapter && r.TargetRef == target && r.State == state {
			return true
		}
	}
	return false
}

func (d *demo) unblock(ctx context.Context) error {
	if err := d.get(ctx, "Sweep", profile, 403, false); err != nil {
		return err
	}
	if err := d.actions.Wait(ctx); err != nil {
		return err
	}
	deny, err := os.ReadFile(d.blockfile)
	if err != nil {
		return err
	}
	if !strings.Contains(string(deny), "Sweep") || !d.receipt("blockfile", "Sweep", "applied") {
		return errors.New("missing Nginx block")
	}
	k := enforce.Target{Tenant: tenant, Scope: enforce.Session, Ref: "Sweep"}
	d.coord.RemoveBlock(k)
	d.actions.CancelAndRevoke(k.Tenant, k.Scope, k.Ref)
	return d.get(ctx, "Sweep", profile, 200, true)
}
