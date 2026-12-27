package livedemo

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/0xauditx/trailglass/internal/console"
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
	// Keep the original concurrent burst and its exact accounting independent
	// from the variable ordering of the four toolchain clients.
	for _, scenario := range []func(context.Context) error{d.simulatedWrite, d.pathSweep, d.toolchain, d.exfiltration} {
		if err := scenario(ctx); err != nil {
			return err
		}
	}
	if err := d.actions.Wait(ctx); err != nil {
		return err
	}
	snap = d.coord.Snapshot()
	if snap.Degraded != 0 || d.disrupted.Load() != 0 || snap.Counters["invalid_events"] != 0 || snap.Counters["observation_drops"] != 0 || snap.Counters["store_errors"] != 0 || snap.Counters["action_drops"] != 0 || d.hits.Load() != d.expected.Load() || snap.PoWSolved != 2 || snap.DecoyIsolated != 3 {
		return errors.New("extended burst decision or backend accounting mismatch")
	}
	want := map[string]string{"Worker_2": enforce.HoneySubmit, "Scanner_Sweep": enforce.PathSweepBlock, "Exfil_Client": enforce.ExfilBlock, "GraphQL_Batch": enforce.GraphQLBlock}
	for _, b := range snap.ActiveBlocks {
		if b.Scope != enforce.Session || want[b.Ref] != b.Reason || !d.receipt("generic", b.Ref, "applied") {
			return fmt.Errorf("unexpected block or missing receipt for %s", b.Ref)
		}
		delete(want, b.Ref)
	}
	if len(want) != 0 {
		return fmt.Errorf("missing active demo blocks: %v", want)
	}
	_, err = fmt.Fprintf(out, `TRAILGLASS · LIVE SHIELD · loopback HTTP
PASS  Office NAT + CI + AI   %d/%d HTTP 200 · 0 disruptions
PASS  A  Honey-key replay    200 decoy → 403 block · 0 origin hits · workers linked
PASS  B  D05 object sweep    12 origin denials → 429 proof → session block
PASS  C  Browser recovery    14-bit proof → 303 pass cookie → 200 products
PASS  D  Cache fanout        %d link revoked · both readers allowed
PASS  E  Operator unblock    403 → 200 · Nginx entry removed
PASS  F  D06 simulated write 201 synthetic key · 0 origin hits
PASS  G  D08 path sweep      404 → 429 → 403 · active session block
PASS  H  D09 toolchain       4 concurrent clients → 429 challenge
PASS  I  D10 gzip + GraphQL  500/1,000 delivered · page 11 → 403 · 31 aliases → 403 (0 origin hits)
10/10 passed · %d origin hits · %d webhook deliveries · %d degraded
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
	c.pass, err = d.solve(ctx, c.session, res)
	if err != nil {
		return err
	}
	if _, err = d.expect(ctx, call{session: "Browser", path: products, pass: c.pass}, 200, true); err != nil {
		return err
	}
	// Retry the challenged object, proving the cookie changes the decision.
	_, err = d.expect(ctx, c, 200, true)
	return err
}

func (d *demo) solve(ctx context.Context, session string, res result) (*http.Cookie, error) {
	token := res.header.Get("X-Trailglass-Challenge")
	fields := strings.Split(token, ".")
	if len(fields) != 6 || fields[2] != "14" {
		return nil, errors.New("unexpected browser challenge")
	}
	var solution string
	for i := 0; i < 1<<22; i++ {
		if i%1024 == 0 && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		candidate := strconv.Itoa(i)
		digest := sha256.Sum256([]byte(token + "." + candidate))
		if binary.BigEndian.Uint16(digest[:])>>2 == 0 {
			solution = candidate
			break
		}
	}
	if solution == "" {
		return nil, errors.New("demo proof budget exceeded")
	}
	proof := url.Values{"token": {token}, "solution": {solution}, "return": {products}}
	verified, err := d.expect(ctx, call{session: session, path: enforce.VerifyPath, proof: proof}, 303, false)
	if err != nil {
		return nil, err
	}
	resp := http.Response{Header: verified.header}
	cookies := resp.Cookies()
	if len(cookies) != 1 || cookies[0].Name != "tg_pass" || !cookies[0].HttpOnly || verified.header.Get("Location") != products {
		return nil, errors.New("missing signed pass cookie")
	}
	return cookies[0], nil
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

func (d *demo) simulatedWrite(ctx context.Context) error {
	r, err := d.expect(ctx, call{session: "Write_Decoy", path: "/api/v1/internal/tokens", jsonBody: `{"name":"demo"}`}, 201, false)
	if err != nil {
		return err
	}
	_, err = syntheticKey(r)
	return err
}

func syntheticKey(r result) (string, error) {
	var token struct {
		Key string `json:"api_key"`
	}
	if r.code != 201 || r.header.Get("X-Demo-Origin") != "" || json.Unmarshal([]byte(r.body), &token) != nil || !strings.HasPrefix(token.Key, "tg_hk_") {
		return "", errors.New("missing synthetic write token")
	}
	return token.Key, nil
}

func (d *demo) pathSweep(ctx context.Context) error {
	for i := 1; i <= 45; i++ {
		status := 404
		switch {
		case i >= 40:
			status = 403
		case i >= 25:
			status = 429
		}
		if err := d.get(ctx, "Scanner_Sweep", fmt.Sprintf("/api/v1/probe-%02d", i), status, status == 404); err != nil {
			return err
		}
	}
	return nil
}

func (d *demo) toolchain(ctx context.Context) error {
	agents := []string{"Go-http-client/1.1", "curl/8.7.1", "nuclei/3.3", "Mozilla/5.0 Chrome/131"}
	results := make([]result, len(agents))
	errs := make([]error, len(agents))
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i, ua := range agents {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			results[i], errs[i] = d.request(ctx, call{session: "Toolchain", path: health, ua: ua})
		}()
	}
	close(start)
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		return err
	}
	var challenges uint64
	for _, r := range results {
		hit := r.header.Get("X-Demo-Origin") == "1"
		switch {
		case r.code == 200 && hit:
			d.expected.Add(1)
		case r.code == 429 && !hit && r.header.Get("X-Trailglass-Challenge") != "":
			challenges++
		default:
			return fmt.Errorf("toolchain returned HTTP %d, origin=%t", r.code, hit)
		}
	}
	if challenges == 0 || d.coord.Snapshot().DetectorHits["D09"] != challenges {
		return errors.New("missing D09 toolchain challenge")
	}
	return nil
}

func (d *demo) exfiltration(ctx context.Context) error {
	c := call{session: "Exfil_Client"}
	for page := 1; page <= 20; page++ {
		c.path = fmt.Sprintf("/api/v1/customers?page=%d&limit=50", page)
		if page > 10 {
			if _, err := d.expect(ctx, c, 403, false); err != nil {
				return err
			}
			continue
		}
		if page == 6 {
			r, err := d.expect(ctx, c, 429, false)
			if err != nil {
				return err
			}
			c.pass, err = d.solve(ctx, c.session, r)
			if err != nil {
				return err
			}
		}
		r, err := d.expect(ctx, c, 200, true)
		if err != nil {
			return err
		}
		if err := checkPage(r, page); err != nil {
			return err
		}
	}
	query := call{session: "GraphQL_Batch", path: "/graphql", jsonBody: dashboard}
	if _, err := d.expect(ctx, query, 200, true); err != nil {
		return err
	}
	query.jsonBody = batchQuery()
	_, err := d.expect(ctx, query, 403, false)
	return err
}

func checkPage(r result, page int) error {
	var payload struct {
		Page      int
		Customers []customer
	}
	if !r.gzip || json.Unmarshal([]byte(r.body), &payload) != nil || payload.Page != page || len(payload.Customers) != 50 {
		return fmt.Errorf("invalid gzip customer page %d", page)
	}
	for i, row := range payload.Customers {
		if row.ID != (page-1)*50+i+1 || row.Email == "" || row.Phone == "" || row.Balance <= 0 {
			return fmt.Errorf("invalid customer on page %d", page)
		}
	}
	return nil
}

func batchQuery() string {
	var batch strings.Builder
	batch.WriteString(`{"query":"{ `)
	for i := range 31 {
		fmt.Fprintf(&batch, "page%d: customers(first:1,offset:%d) { id } ", i, i)
	}
	batch.WriteString(`}" }`)
	return batch.String()
}

func (r result) challenge() bool {
	return r.code == http.StatusTooManyRequests && r.header.Get("X-Trailglass-Challenge") != "" && r.header.Get("X-Trailglass-Budget-Scope") == ""
}

func (r result) routeLimited() bool {
	if r.code != http.StatusTooManyRequests || r.header.Get("X-Trailglass-Budget-Scope") != "route" ||
		r.header.Get("X-Trailglass-Challenge") != "" || r.header.Get("X-Demo-Origin") != "" {
		return false
	}
	retry, err := strconv.Atoi(r.header.Get("Retry-After"))
	var payload struct {
		Error      string `json:"error"`
		RetryAfter int    `json:"retry_after"`
	}
	return err == nil && retry > 0 && json.Unmarshal([]byte(r.body), &payload) == nil &&
		payload.Error == "export_budget_exhausted" && payload.RetryAfter == retry
}

// Keep these credential controls separate from the 20-page browser comparison.
// Each budget row retains only its latest decision. Stop the peer at the cap
// and orders at the advisory threshold so both remain visible after page 11.
func (d *demo) apiExport(ctx context.Context, suffix, mode string) error {
	a, b := "demo-a"+suffix, "demo-b"+suffix
	for _, run := range []struct {
		key, route string
		pages      int
	}{
		{a, "/api/customers", 11},
		{a, "/api/orders", 6},
		{b, "/api/customers", 10},
	} {
		for page := 1; page <= run.pages; page++ {
			path := fmt.Sprintf("%s?page=%d&limit=50", run.route, page)
			r, err := d.request(ctx, call{apiKey: run.key, path: path})
			if err != nil {
				return err
			}
			if page == 11 && mode == string(enforce.ModeEnforce) {
				if !r.routeLimited() {
					return fmt.Errorf("expected route budget refusal on %s, got HTTP %d", path, r.code)
				}
				continue
			}
			if r.code != http.StatusOK || r.header.Get("X-Demo-Origin") != "1" {
				return fmt.Errorf("expected origin response on %s, got HTTP %d", path, r.code)
			}
			if run.route == "/api/customers" {
				if err := checkPage(r, page); err != nil {
					return err
				}
			}
		}
	}
	_ = d.coord.Snapshot()
	return nil
}

// Measure only this run's loopback responses. Background traffic and response-
// side decisions can both change the coordinator's counters between requests.
func (d *demo) trigger(ctx context.Context, scenario string) (console.DemoRunResult, error) {
	suffix := "_" + strconv.FormatUint(d.runSeq.Add(1), 10)
	out := console.DemoRunResult{Scenario: scenario, Mode: string(d.coord.Snapshot().Mode)}
	send := func(c call) (result, error) {
		r, err := d.request(ctx, c)
		if err != nil {
			return result{}, err
		}
		out.RequestsSent++
		hit := r.header.Get("X-Demo-Origin") == "1"
		if hit {
			out.OriginHits++
		}
		switch {
		case hit && (r.code == 200 || r.code == 404):
		case !hit && r.code == 201:
			out.DecoyIsolated++
		case !hit && r.challenge():
			out.Challenged++
		case !hit && r.code == 403 || r.routeLimited():
			out.Blocked++
		default:
			return result{}, fmt.Errorf("unexpected demo HTTP %d, origin=%t", r.code, hit)
		}
		return r, nil
	}
	switch scenario {
	case "exfil":
		out.Label = "API Data Drain (D10)"
		c := call{session: "SimExfil" + suffix, browser: true}
		for page := 1; page <= 20; page++ {
			c.path = fmt.Sprintf("/api/v1/customers?page=%d&limit=50", page)
			out.RecordsAttempted += 50
			r, err := send(c)
			if err != nil {
				return out, err
			}
			if r.challenge() && !out.PoWSolved {
				c.pass, err = d.solve(ctx, c.session, r)
				if err != nil {
					return out, err
				}
				out.PoWSolved = true
				out.RequestsSent++ // The proof verification, in addition to the page retry.
				r, err = send(c)
				if err != nil {
					return out, err
				}
			}
			if r.code == 403 || r.code == 429 {
				continue
			}
			if err := checkPage(r, page); err != nil {
				return out, err
			}
			out.RecordsDelivered += 50
		}
		if err := d.apiExport(ctx, suffix, out.Mode); err != nil {
			return out, err
		}
		out.Outcome = "leaked"
		switch {
		case out.RecordsDelivered < out.RecordsAttempted:
			out.Outcome = "protected"
			out.Summary = fmt.Sprintf("circuit breaker stopped at %d/1,000 (%d protected)", out.RecordsDelivered, out.RecordsAttempted-out.RecordsDelivered)
			if out.PoWSolved {
				out.Summary = "PoW solved · " + out.Summary
			}
		case out.PoWSolved:
			out.Summary = "PoW solved · still 1,000/1,000 leaked (challenge-only)"
		case out.Mode == string(enforce.ModeShadow):
			out.Summary = "1,000/1,000 records leaked (shadow observe-only)"
		default:
			out.Summary = "1,000/1,000 records leaked"
		}
	case "mcp":
		out.Label = "MCP Guard (D11)"
		c := call{session: "SimMCP" + suffix, path: "/mcp", jsonBody: `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"catalog_lookup"}}`}
		normal, err := send(c)
		if err != nil {
			return out, err
		}
		const read = `{"jsonrpc":"2.0","method":"resources/read","params":{"uri":"demo://catalog"}}`
		c.jsonBody = "[" + strings.Repeat(read+",", 20) + read + "]"
		batch, err := send(c)
		if err != nil {
			return out, err
		}
		api, err := send(call{session: c.session, path: profile})
		if err != nil {
			return out, err
		}
		if normal.code != 200 || api.code != 200 {
			return out, errors.New("MCP demo disrupted a benign request")
		}
		out.Summary = fmt.Sprintf("Tool HTTP %d · 21 reads HTTP %d · profile HTTP %d", normal.code, batch.code, api.code)
	case "graphql":
		out.Label = "GraphQL Alias Bomb"
		c := call{session: "SimGraphQL" + suffix, path: "/graphql", jsonBody: dashboard}
		if _, err := send(c); err != nil {
			return out, err
		}
		c.jsonBody = batchQuery()
		batch, err := send(c)
		if err != nil {
			return out, err
		}
		out.Summary = fmt.Sprintf("31 aliases → HTTP %d · %d/2 origin hits", batch.code, out.OriginHits)
	case "decoy":
		out.Label = "Honey-Key Replay"
		write, err := send(call{session: "SimWrite" + suffix, path: "/api/v1/internal/tokens", jsonBody: `{"name":"demo"}`})
		if err != nil {
			return out, err
		}
		key, err := syntheticKey(write)
		if err != nil {
			return out, err
		}
		replay, err := send(call{session: "SimReplay" + suffix, path: profile, key: key})
		if err != nil {
			return out, err
		}
		out.Outcome = "isolated"
		out.Summary = fmt.Sprintf("201 synthetic key · 0 write origin hits · replay HTTP %d", replay.code)
	case "path_sweep":
		out.Label = "Path Sweep (D08)"
		misses := 0
		for i := 1; i <= 45; i++ {
			r, err := send(call{session: "SimSweep" + suffix, path: fmt.Sprintf("/api/v1/probe-%02d", i)})
			if err != nil {
				return out, err
			}
			if r.code == 404 {
				misses++
			}
		}
		out.Summary = fmt.Sprintf("%d × 404 · %d × 429 · %d × 403", misses, out.Challenged, out.Blocked)
	case "office":
		out.Label = "Normal Office Traffic"
		ok := 0
		for i := range 12 {
			c := office[i%len(office)]
			c.session = "Sim" + c.session + suffix
			r, err := send(c)
			if err != nil {
				return out, err
			}
			if r.code == 200 {
				ok++
			} else {
				d.disrupted.Add(1)
			}
		}
		out.Outcome = "allowed"
		if ok != 12 {
			out.Outcome = "disrupted"
		}
		out.Summary = fmt.Sprintf("%d/12 HTTP 200 · %d disrupted", ok, 12-ok)
	default:
		return out, errors.New("unknown demo scenario")
	}
	if out.Outcome == "" {
		switch {
		case out.Blocked > 0:
			out.Outcome = "blocked"
		case out.Challenged > 0:
			out.Outcome = "challenged"
		default:
			out.Outcome = "allowed"
		}
	}
	return out, nil
}
