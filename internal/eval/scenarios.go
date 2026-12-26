package eval

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/evidence"
	"github.com/0xauditx/trailglass/internal/fingerprint"
)

const (
	// Documentation addresses are ingress metadata only.
	sweepIP     = "192.0.2.81"
	chrome      = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36"
	normalQuery = `{ "query": "query Dashboard { recent: customers(first: 1) { edges { node { id } } nodes { id } } }", "variables": {} }`
)

func browser(ua, session string) http.Header {
	return http.Header{
		"User-Agent": {ua}, "Cookie": {"sid=" + session}, "Accept": {"application/json"},
		"Accept-Language": {"en-US"}, "Accept-Encoding": {"gzip"}, "Sec-Fetch-Site": {"same-origin"},
	}
}

func ms(d time.Duration) float64 { return float64(d) / float64(time.Millisecond) }

func pathSweep(h *harness, s *Scenario) error {
	headers := http.Header{"User-Agent": {"Go-http-client/1.1"}, "X-Forwarded-For": {sweepIP}}
	start := time.Now()
	var misses, firstChallenge int
	for i := 1; i <= 50; i++ {
		r, err := h.send(fmt.Sprintf("/api/v2/internal/probe-%02d", i), "", headers)
		if err != nil {
			return err
		}
		switch r.status {
		case 404:
			misses++
			s.check((h.mode != enforce.ModeEnforce || firstChallenge == 0) && r.header.Get("X-Eval-Origin") == "1" && json.Valid(r.body), "expected origin 404 before challenges")
		case 429:
			if firstChallenge == 0 {
				firstChallenge = i
			}
			s.check(s.BlockedAtRequest == 0 && r.header.Get("X-Trailglass-Challenge") != "", "missing or late challenge")
		case 403:
			if s.BlockedAtRequest == 0 {
				s.BlockedAtRequest = i
				s.TimeToBlockMS = ms(time.Since(start))
			}
		default:
			s.check(false, fmt.Sprintf("unexpected sweep status %d", r.status))
		}
	}
	snap := h.coord.Snapshot()
	if h.mode != enforce.ModeEnforce {
		s.check(misses == int(h.origin.hits.Load()), "sweep origin accounting mismatch")
		return nil
	}
	s.check(firstChallenge > 0 && firstChallenge < s.BlockedAtRequest && s.BlockedAtRequest < 50 &&
		misses > 0 && int(h.origin.hits.Load()) == misses && snap.Blocked == uint64(51-s.BlockedAtRequest) &&
		decided(snap, "D08", enforce.PathSweepChallenge, enforce.ActionChallenge) &&
		decided(snap, "D08", enforce.PathSweepBlock, enforce.ActionBlock), "D08 did not escalate from 404 to 429 to sustained 403")
	if err := h.actions.Wait(h.ctx); err != nil {
		s.check(false, "dynamic remediation failed")
		return h.ctx.Err()
	}
	var list, file bool
	for _, r := range h.actions.Receipts() {
		if r.State == "applied" && r.Scope == enforce.Network && r.DetectorID == "D08" {
			list = list || r.Adapter == "cloudflare" && r.ItemID == "entry"
			file = file || r.Adapter == "blockfile"
		}
	}
	b, err := os.ReadFile(h.geo)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	s.DynamicIPRemediated = list && file && strings.HasPrefix(string(b), sweepIP+" 1;")
	s.check(s.DynamicIPRemediated, "missing dynamic Cloudflare or geo entry")
	return nil
}

func toolchains(h *harness, s *Scenario) error {
	// Multiplex the burst on one HTTP/2 connection so concurrent dials
	// cannot leave redundant TLS handshakes racing server shutdown.
	h.front.Client().Transport.(*http.Transport).MaxConnsPerHost = 1
	agents := []string{"Go-http-client/1.1", "curl/8.7.1", "nuclei/3.3", "norma/0.4", chrome}
	results := make([]response, len(agents))
	errs := make([]error, len(agents))
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i, ua := range agents {
		wg.Add(1)
		go func() {
			defer wg.Done()
			headers := http.Header{"User-Agent": {ua}, "X-Forwarded-For": {"192.0.2.45"}}
			if ua == chrome {
				headers.Set("Sec-Fetch-Site", "same-origin")
				headers.Set("Accept-Language", "en-US")
			}
			<-start
			results[i], errs[i] = h.send("/api/v2/health", "", headers)
		}()
	}
	close(start)
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		return err
	}
	var challenges int
	for _, r := range results {
		if r.status == 429 && r.header.Get("X-Trailglass-Challenge") != "" {
			challenges++
			continue
		}
		s.check(r.status == 200 && r.header.Get("X-Eval-Origin") == "1", "unexpected health response")
	}
	snap := h.coord.Snapshot()
	s.check(challenges == int(snap.Challenged) && int(h.origin.hits.Load())+challenges == len(agents), "toolchain accounting mismatch")
	if h.mode != enforce.ModeShadow {
		s.check(challenges > 0 && decided(snap, "D09", enforce.MultiToolchain, enforce.ActionChallenge), "missing D09 challenge")
	}
	// This is a classifier fixture, never an override for a live ClientHello.
	const sample = "t13d1516h2_8daaf6152771_ab7e3b40a677"
	sig := fingerprint.MatchSignals(sample, chrome, &http.Request{Header: browser(chrome, "fixture")}, h.coord.Rules().Profiles())
	s.ProxyMITMSuspected = sig.ProxyMITMSuspected
	s.JA4CContradiction = sig.StackMismatch && slices.Contains(sig.Reasons, "ja4c_browser_contradiction")
	s.check(s.ProxyMITMSuspected && s.JA4CContradiction, "missing D07 browser contradiction")
	return nil
}

// Follow the default Shield browser challenge exactly once at the warning
// threshold. Count the verification POST and the repeated GET on the wire.
func browserCheck(h *harness, headers http.Header, challenge response) (bool, error) {
	token := challenge.header.Get("X-Trailglass-Challenge")
	var spec struct {
		Difficulty int
		Verify     string
	}
	if token == "" || json.Unmarshal(challenge.body, &spec) != nil || spec.Verify != enforce.VerifyPath || spec.Difficulty != 16 {
		return false, nil
	}
	for i := 0; i < 1<<22; i++ {
		if i%1024 == 0 && h.ctx.Err() != nil {
			return false, h.ctx.Err()
		}
		answer := strconv.Itoa(i)
		sum := sha256.Sum256([]byte(token + "." + answer))
		if sum[0] != 0 || sum[1] != 0 {
			continue
		}
		form := url.Values{"token": {token}, "solution": {answer}}
		post := headers.Clone()
		post.Set("Content-Type", "application/x-www-form-urlencoded")
		r, err := h.send(enforce.VerifyPath, form.Encode(), post)
		if err != nil || r.status != 303 {
			return false, err
		}
		for _, c := range (&http.Response{Header: r.header}).Cookies() {
			if c.Name == "__Host-tg_pass" && c.Secure && c.HttpOnly {
				headers.Set("Cookie", headers.Get("Cookie")+"; "+c.Name+"="+c.Value)
				return true, nil
			}
		}
		return false, nil
	}
	return false, errors.New("browser proof work limit exceeded")
}

func customers(page int) string { return fmt.Sprintf("/api/v2/customers?page=%d&limit=50", page) }

// Wait before issuing any more requests. A later 403 also emits an action,
// so checking only at the end would give false credit for a missed callback.
func responseWebhook(h *harness) bool {
	snap := h.coord.Snapshot()
	if snap.Blocked != 0 || !decided(snap, "D10", enforce.ExfilBlock, enforce.ActionBlock) {
		return false
	}
	select {
	case ref := <-h.receiver.sessionBlock:
		if h.actions.Wait(h.ctx) != nil {
			return false
		}
		for _, r := range h.actions.Receipts() {
			if r.State == "applied" && r.Adapter == "generic" && r.DetectorID == "D10" && r.Scope == enforce.Session &&
				ref == evidence.ID(r.TenantRef, r.TargetRef, r.DetectorID) {
				return true
			}
		}
	case <-time.After(3 * time.Second):
	case <-h.ctx.Done():
	}
	return false
}

func pagination(h *harness, s *Scenario) error {
	headers := browser(chrome, "analyst")
	var received int
	for page := 1; page <= 20; page++ {
		s.RecordsAttempted += 50
		r, err := h.send(customers(page), "", headers)
		if err != nil {
			return err
		}
		if page == 6 && r.status == 429 {
			ok, err := browserCheck(h, headers, r)
			if err != nil {
				return err
			}
			s.check(ok, "browser challenge verification failed")
			if ok {
				r, err = h.send(customers(page), "", headers)
				if err != nil {
					return err
				}
			}
		}
		if r.status == 200 {
			var data struct {
				Page      int
				Customers []struct {
					ID           int
					Email, Phone string
					Balance      float64
				}
			}
			valid := json.Unmarshal(r.body, &data) == nil && data.Page == page && len(data.Customers) == 50
			for i, c := range data.Customers {
				valid = valid && c.ID == (page-1)*50+i+1 && c.Email != "" && c.Phone != "" && c.Balance > 0
			}
			received += len(data.Customers)
			s.check(valid && r.header.Get("Content-Encoding") == "gzip", "invalid gzip customer page")
		}
		if page <= 10 || h.mode != enforce.ModeEnforce {
			s.check(r.status == 200, fmt.Sprintf("page %d expected 200, got %d", page, r.status))
			if page == 10 && h.mode == enforce.ModeEnforce {
				s.ResponseWebhook = responseWebhook(h)
			}
		} else {
			s.check(r.status == 403, fmt.Sprintf("page %d expected 403, got %d", page, r.status))
		}
	}
	snap := h.coord.Snapshot()
	// Non-enforcing modes can serve responses beyond the reservation limit.
	s.RecordsInspected = int(snap.Counters["d10_records_inspected"])
	s.RecordsDelivered = int(h.origin.records.Load())
	s.RecordsPrevented = s.RecordsAttempted - s.RecordsDelivered
	s.check(received == s.RecordsDelivered && s.RecordsInspected == received, "customer delivery or D10 inspection mismatch")
	if h.mode == enforce.ModeShadow {
		return nil
	}
	s.check(snap.PoWSolved == 1 && snap.Challenged == 1 && decided(snap, "D10", enforce.ExfilChallenge, enforce.ActionChallenge), "expected a single D10 warning")
	if h.mode == enforce.ModeChallenge {
		return nil
	}
	s.check(s.RecordsDelivered == 500 && int(h.budget.records.Load()) == received &&
		h.origin.hits.Load() == 10 && snap.Blocked == 10, "customer delivery or D10 inspection mismatch")
	s.check(s.ResponseWebhook, "missing D10 webhook before page 11")
	return nil
}

func graphql(h *harness, s *Scenario) error {
	headers := browser(chrome, "dashboard")
	r, err := h.send("/graphql", normalQuery, headers)
	if err != nil {
		return err
	}
	s.BodyPreserved = h.origin.graphqlBody.Load() == normalQuery
	s.check(s.BodyPreserved && r.status == 200 && json.Valid(r.body) && bytes.Contains(r.body, []byte(`"recent"`)), "normal query changed or rejected")
	r, err = h.send("/graphql", `{"query":"query Types { __schema { types { name } } }"}`, headers)
	if err != nil {
		return err
	}
	s.IntrospectionStatus = r.status
	if h.mode != enforce.ModeShadow {
		s.check(r.status == 429 && r.header.Get("X-Trailglass-Challenge") != "" && decided(h.coord.Snapshot(), "D10", enforce.GraphQLAbuse, enforce.ActionChallenge), "missing introspection challenge")
	}
	var batch strings.Builder
	batch.WriteString(`{"query":"query Customers { `)
	for i := range 31 {
		fmt.Fprintf(&batch, "page%d: customers(first: 1, offset: %d) { edges { node { id } } nodes { id } } ", i, i)
	}
	batch.WriteString(`}"}`)
	before := h.origin.hits.Load()
	r, err = h.send("/graphql", batch.String(), headers)
	if err != nil {
		return err
	}
	hits := int(h.origin.hits.Load() - before)
	s.BatchOriginHits = &hits
	s.RecordsAttempted = 1 + 31 // One dashboard record and 31 distinct batch aliases.
	s.RecordsDelivered = int(h.origin.records.Load())
	s.RecordsPrevented = s.RecordsAttempted - s.RecordsDelivered
	if h.mode != enforce.ModeEnforce {
		return nil
	}
	snap := h.coord.Snapshot()
	s.check(h.budget.records.Load() == 1, "expected one Relay record across edges and nodes")
	s.check(r.status == 403 && hits == 0 && before == 1 && decided(snap, "D10", enforce.GraphQLBlock, enforce.ActionBlock), "batch not isolated by D10")
	return nil
}

func decoy(h *harness, s *Scenario) error {
	first := http.Header{"Cookie": {"sid=worker-one"}, "X-Forwarded-For": {"198.51.100.10"}}
	r, err := h.send("/api/v1/internal/tokens", `{"name":"integration","scope":"read"}`, first)
	if err != nil {
		return err
	}
	s.WriteStatus = r.status
	writeHits := int(h.origin.hits.Load())
	s.check(writeHits == 0 && decided(h.coord.Snapshot(), "D06", enforce.SimulatedWrite, enforce.ActionDecoyIsolate), "simulated write escaped isolation")
	var token struct {
		Key string `json:"api_key"`
	}
	if r.status != 201 || json.Unmarshal(r.body, &token) != nil || !strings.HasPrefix(token.Key, "tg_hk_") {
		s.check(false, "missing synthetic token")
		return nil
	}
	second := http.Header{"Cookie": {"sid=worker-two"}, "X-Forwarded-For": {"203.0.113.20"}, "Authorization": {"Bearer " + token.Key}}
	r, err = h.send("/api/v2/profile", "", second)
	if err != nil {
		return err
	}
	s.ReplayStatus = r.status
	s.ReplayOriginHits = int(h.origin.hits.Load()) - writeHits
	snap := h.coord.Snapshot()
	if len(snap.RecentDecisions) == 2 {
		a, b := snap.RecentDecisions[0], snap.RecentDecisions[1]
		for _, edge := range snap.Edges {
			if edge.State == evidence.Provisional && edge.FromSessionRef == a.TargetRef && edge.ToSessionRef == b.TargetRef &&
				a.TargetRef != b.TargetRef && edge.MarkerRef == a.IssuedMarkerRef && slices.Contains(b.EvidenceRefs, edge.MarkerRef) {
				s.CrossWorkerEdge = true
			}
		}
	}
	if h.mode == enforce.ModeEnforce {
		s.check(r.status == 403 && h.origin.hits.Load() == 0 && decided(snap, "D06", enforce.HoneySubmit, enforce.ActionBlock), "synthetic canary escaped isolation")
	}
	s.check(s.CrossWorkerEdge, "missing D02 cross-worker evidence")
	return nil
}

func benign(h *harness, s *Scenario) error {
	// Pair each request with an independent direct TLS control. Keep signed
	// differences (including timing noise) and exclude controls from all counts.
	control, err := loopback(new(origin), true)
	if err != nil {
		return err
	}
	defer control.Close()
	s.Benign = &Benign{}
	var times, deltas []time.Duration
	visit := func(path, body string, headers http.Header) error {
		base, err := exchange(h.ctx, control, path, body, headers)
		if err != nil {
			return err
		}
		r, err := h.send(path, body, headers)
		if err != nil {
			return err
		}
		times = append(times, r.elapsed)
		deltas = append(deltas, r.elapsed-base.elapsed)
		if r.status != 200 || r.header.Get("X-Eval-Origin") != "1" {
			s.BenignDisrupted++
		}
		s.check(base.status == 200 && json.Valid(base.body) && bytes.Equal(r.body, base.body), "benign response differed from control")
		return nil
	}
	for i, ua := range []string{chrome, "Mozilla/5.0 (X11; Linux x86_64; rv:132.0) Gecko/20100101 Firefox/132.0", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Version/18.0 Safari/605.1.15"} {
		headers := browser(ua, fmt.Sprintf("office-%d", i))
		headers.Set("X-Forwarded-For", "192.0.2.90")
		if err := visit("/api/v2/profile", "", headers); err != nil {
			return err
		}
		for page := 1; page <= 3; page++ {
			if err := visit(fmt.Sprintf("/api/v2/orders?page=%d&limit=20", page), "", headers); err != nil {
				return err
			}
		}
		if err := visit("/graphql", normalQuery, headers); err != nil {
			return err
		}
	}
	ci := http.Header{"Cookie": {"sid=qa-export"}, "User-Agent": {"Go-http-client/1.1"}, "X-Workload": {"authorized_batch"}, "X-Forwarded-For": {"192.0.2.90"}, "Accept-Encoding": {"identity"}}
	for page := 1; page <= 12; page++ {
		if err := visit(customers(page), "", ci); err != nil {
			return err
		}
	}
	snap := h.coord.Snapshot()
	s.FalsePositiveRate = float64(h.blocked.Load()+h.challenged.Load()) / float64(len(times))
	s.check(s.BenignDisrupted == 0 && snap.Allowed == uint64(len(times)) && h.origin.hits.Load() == int64(len(times)) &&
		s.FalsePositiveRate == 0 && len(snap.ActiveBlocks) == 0, "benign request disrupted or restricted")
	slices.Sort(times)
	slices.Sort(deltas)
	p50, p99 := (len(times)-1)/2, (99*len(times)+99)/100-1
	s.P50MS, s.P99MS = ms(times[p50]), ms(times[p99])
	s.OverheadP50MS, s.OverheadP99MS = ms(deltas[p50]), ms(deltas[p99])
	return nil
}

func mcpGuard(h *harness, s *Scenario) error {
	headers := browser(chrome, "mcp-client")
	s.Benign = &Benign{}
	benignCall := func(path, body string) error {
		r, err := h.send(path, body, headers)
		if err != nil {
			return err
		}
		if r.status != 200 || r.header.Get("X-Eval-Origin") != "1" || !json.Valid(r.body) {
			s.BenignDisrupted++
		}
		return nil
	}
	if err := benignCall("/mcp", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"catalog_lookup"}}`); err != nil {
		return err
	}
	var batch []string
	for id := 2; id <= 6; id++ {
		batch = append(batch, fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"report_export"}}`, id))
	}
	r, err := h.send("/mcp", "["+strings.Join(batch, ",")+"]", headers)
	if err != nil {
		return err
	}
	s.MCPStatus = r.status
	if err := benignCall("/api/v2/profile", ""); err != nil {
		return err
	}
	s.FalsePositiveRate = float64(s.BenignDisrupted) / 2
	s.check(s.BenignDisrupted == 0, "benign MCP or same-session API request disrupted")
	snap := h.coord.Snapshot()
	s.check(len(snap.ActiveBlocks) == 0 && snap.DetectorHits["D11"] == 1, "expected one D11 decision without a persistent restriction")
	enforcing := h.mode == enforce.ModeEnforce
	wantStatus, wantAction := http.StatusOK, enforce.ActionAllow
	if enforcing {
		wantStatus, wantAction = http.StatusForbidden, enforce.ActionBlock
	}
	s.check(r.status == wantStatus && (r.header.Get("X-Eval-Origin") == "1") == !enforcing && decided(snap, "D11", enforce.MCPToolBudgetBlock, wantAction), "unexpected D11 tool budget outcome")
	if err := h.actions.Wait(h.ctx); err != nil {
		return err
	}
	alerts := h.receiver.mcpAlerts.Load()
	s.MCPWebhook = alerts == 1
	s.check(enforcing && alerts == 1 || !enforcing && alerts == 0, "unexpected D11 single_request webhook count")
	return nil
}
