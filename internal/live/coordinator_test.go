package live

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/evidence"
	"github.com/0xauditx/trailglass/internal/inspect"
	"github.com/0xauditx/trailglass/internal/rules"
	"github.com/0xauditx/trailglass/internal/state"
	embedded "github.com/0xauditx/trailglass/rules"
)

func create(t testing.TB, o Options) *Coordinator {
	t.Helper()
	c, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return c
}

func TestTemplates(t *testing.T) {
	for _, id := range []string{"1042", "0123456789abcdef", "00000000-0000-0000-0000-000000000000"} {
		if p, obj := NormalizePathTemplate("/api/v1/users/" + id + "?a=1"); p != "/api/v1/users/{id}" || obj != id {
			t.Fatal(p, obj)
		}
	}
	if p, obj := NormalizePathTemplate("/teams/a/files/note", "/teams/{team}/files/{slug}"); p != "/teams/{team}/files/{slug}" || obj != "note" {
		t.Fatal(p, obj)
	}
}

func TestSweep(t *testing.T) {
	ctx := context.Background()
	for _, variant := range []string{"normal", "denied", "mismatch", "listed", "batch", "repeated"} {
		c := create(t, Options{Mode: enforce.ModeEnforce})
		r := RequestFacts{Tenant: "t", SessionRef: "s", RouteTemplate: "/users/{id}", IsChallengeEligible: true, HeaderMismatch: variant == "mismatch"}
		if variant == "listed" {
			c.AddAllowlist(enforce.Target{Tenant: "t", Scope: enforce.Session, Ref: "s"}, time.Minute)
		}
		if variant == "batch" {
			r.WorkloadClass = "authorized_batch"
		}
		for i := 1; i <= 14; i++ {
			r.ObjectID = strconv.Itoa(i)
			if variant == "repeated" {
				r.ObjectID = "1"
			}
			d := c.Decide(ctx, r)
			want := enforce.ActionAllow
			switch {
			case variant == "denied" && i > 12:
				want = enforce.ActionBlock
			case variant == "normal" && i > 12 || variant == "mismatch" && i > 8:
				want = enforce.ActionChallenge
			}
			if d.Action != want {
				t.Fatal(variant, i, d)
			}
			if variant == "denied" {
				c.Observe(ResponseFacts{Tenant: "t", SessionRef: "s", RequestID: r.ObjectID, RouteTemplate: r.RouteTemplate, ObjectID: r.ObjectID, Status: 401})
			}
		}
		r.Tenant = "other"
		if c.Decide(ctx, r).Action != enforce.ActionAllow {
			t.Fatal("cross tenant")
		}
	}
}

func TestWindow(t *testing.T) {
	c := create(t, Options{Mode: enforce.ModeEnforce, SweepWindow: 10 * time.Millisecond, SweepThreshold: 2})
	r := RequestFacts{Tenant: "t", SessionRef: "s", RouteTemplate: "/{id}", IsChallengeEligible: true}
	for i := range 3 {
		r.ObjectID = strconv.Itoa(i)
		c.Decide(context.Background(), r)
	}
	time.Sleep(15 * time.Millisecond)
	if d := c.Decide(context.Background(), r); d.Action != enforce.ActionAllow {
		t.Fatal(d)
	}
}

func TestEngineAndMode(t *testing.T) {
	c := create(t, Options{Mode: enforce.ModeShadow, OnAction: func(d Decision) {
		if len(d.ReasonCodes) > 0 {
			d.ReasonCodes[0] = "changed"
		}
	}})
	ctx := context.Background()
	r := RequestFacts{Tenant: "t", SessionRef: "s", IsChallengeEligible: true}
	for i, group := range []string{"discovery", "config", "auth"} {
		c.Observe(ResponseFacts{Tenant: "t", SessionRef: "s", RequestID: strconv.Itoa(i), Status: 404, RouteGroup: group})
	}
	if d := c.Decide(ctx, r); d.WouldAction != enforce.ActionChallenge || d.Action != enforce.ActionAllow || d.DetectorID != "D01" {
		t.Fatal(d)
	}
	c.SetMode(enforce.ModeChallenge)
	if d := c.Decide(ctx, r); d.Action != enforce.ActionChallenge {
		t.Fatal(d)
	}
	r.PoWPassed = true
	if d := c.Decide(ctx, r); d.Action != enforce.ActionAllow {
		t.Fatal(d)
	}
	c.Observe(ResponseFacts{Tenant: "t", SessionRef: "s", TrustedViolation: true, PolicyViolationRef: "p"})
	if d := c.Decide(ctx, r); d.WouldAction != enforce.ActionBlock || d.Action != enforce.ActionAllow {
		t.Fatal(d)
	}
	if s := c.Snapshot(); s.RecentDecisions[0].ReasonCodes[0] == "changed" || s.Counters["would_block"] != 1 || len(s.ActiveBlocks) > 0 {
		t.Fatal(s)
	}
	c.SetMode(enforce.ModeEnforce)
	if d := c.Decide(ctx, r); d.Action != enforce.ActionBlock || d.DetectorID != "D03" {
		t.Fatal(d)
	}
}

func TestContamination(t *testing.T) {
	c := create(t, Options{Mode: enforce.ModeEnforce})
	ctx := context.Background()
	r := RequestFacts{Tenant: "t", SessionRef: "issuer", IsDecoyRoute: true, IssuedMarkerRef: "mr_ref", MarkerExpiresAt: time.Now().Add(time.Minute)}
	if d := c.Decide(ctx, r); d.Action != enforce.ActionDecoyIsolate {
		t.Fatal(d)
	}
	for _, s := range []string{"second", "third", "fourth"} {
		d := c.Decide(ctx, RequestFacts{Tenant: "t", SessionRef: s, HoneyKeyValid: true, HoneyKeyRef: "mr_ref"})
		if d.Action != enforce.ActionBlock || d.TargetRef != s {
			t.Fatal(d)
		}
	}
	r.IsDecoyRoute = false
	if d := c.Decide(ctx, r); d.Action != enforce.ActionAllow {
		t.Fatal("issuer blocked", d)
	}
	snap := c.Snapshot()
	if len(snap.Edges) < 2 || snap.Edges[len(snap.Edges)-1].State != evidence.Revoked || snap.Counters["marker_correlation_revocations"] != 1 {
		t.Fatal(snap)
	}
}

func TestOverload(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := RequestFacts{Tenant: "t", SessionRef: "s"}
	c := create(t, Options{Mode: enforce.ModeEnforce, FailOpen: true, QueueSize: 1})
	if d := c.Decide(ctx, r); d.Action != enforce.ActionAllow || !d.Degraded {
		t.Fatal(d)
	}
	k := enforce.Target{Tenant: "t", Scope: enforce.Session, Ref: "s"}
	c.AddBlock(k, time.Minute)
	if d := c.Decide(ctx, r); d.Action != enforce.ActionBlock || !d.Degraded {
		t.Fatal(d)
	}
	c.RemoveBlock(k)
	c.Close()
	for range 4 {
		c.Observe(ResponseFacts{Tenant: "t"})
	}
	if c.dropped.Load() == 0 {
		t.Fatal("drop counter")
	}
	c = create(t, Options{Mode: enforce.ModeEnforce})
	if d := c.Decide(ctx, r); d.Action != enforce.ActionBlock || !d.Degraded {
		t.Fatal(d)
	}
}

func TestConcurrent(t *testing.T) {
	c := create(t, Options{FailOpen: true})
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range 50 {
				tenant := fmt.Sprint(i % 4)
				c.Decide(context.Background(), RequestFacts{Tenant: tenant, SessionRef: "s"})
				c.Observe(ResponseFacts{Tenant: tenant, SessionRef: "s", RouteGroup: "api_read", Status: 200})
				if j%20 == 0 {
					c.Snapshot()
				}
			}
		}()
	}
	wg.Wait()
	if c.Snapshot().TotalRequests != 800 {
		t.Fatal("request count")
	}
}

func BenchmarkDecide(b *testing.B) {
	c := create(b, Options{Mode: enforce.ModeEnforce, FailOpen: true, Timeout: time.Second})
	r := RequestFacts{Tenant: "tenant", SessionRef: "session", NetworkRef: "net_ref", RouteTemplate: "/api/users/{id}", ObjectID: "1042", Method: "GET", IsChallengeEligible: true}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if d := c.Decide(context.Background(), r); d.Degraded || d.Action != enforce.ActionAllow {
			b.Fatal(d)
		}
	}
}

func TestRestrictedDecoy(t *testing.T) {
	c := create(t, Options{Mode: enforce.ModeChallenge, FailOpen: true})
	c.AddBlock(enforce.Target{Tenant: "t", Scope: enforce.Session, Ref: "s"}, time.Minute)
	r := RequestFacts{Tenant: "t", SessionRef: "s", IsDecoyRoute: true}
	if d := c.Decide(context.Background(), r); d.Action != enforce.ActionDecoyIsolate {
		t.Fatal(d)
	}
	r.IsDecoyRoute = false
	if d := c.Decide(context.Background(), r); d.Action != enforce.ActionAllow || d.WouldAction != enforce.ActionBlock {
		t.Fatal(d)
	}
	c.SetMode(enforce.ModeEnforce)
	r.SessionRef = "other"
	r.MarkerValid = true
	r.MarkerRef = "mr_valid"
	if d := c.Decide(context.Background(), r); d.Action != enforce.ActionAllow || d.DetectorID != "D02" {
		t.Fatal(d)
	}
	r.MarkerValid = false
	r.HeaderMismatch = true
	if d := c.Decide(context.Background(), r); d.Action != enforce.ActionAllow || d.DetectorID != "D07" {
		t.Fatal(d)
	}
	if len(c.Snapshot().Findings) < 2 {
		t.Fatal("missing live findings")
	}
}

func TestUnauthenticatedScope(t *testing.T) {
	for _, kind := range []string{"network", "fingerprint", "violation"} {
		c := create(t, Options{Mode: enforce.ModeEnforce, SweepThreshold: 2, DenialThreshold: 2, Timeout: time.Second})
		r := RequestFacts{Tenant: "local", NetworkRef: "same_net", IsChallengeEligible: true, RouteTemplate: "/users/{id}"}
		o := ResponseFacts{Tenant: r.Tenant, NetworkRef: r.NetworkRef, Status: 403, RouteTemplate: r.RouteTemplate}
		if kind != "network" {
			r.JA4 = "t13"
			r.UAClass = "browser"
			o.FingerprintRef = r.FingerprintRef()
		}
		if kind == "violation" {
			o.TrustedViolation = true
			o.PolicyViolationRef = "policy"
			c.Observe(o)
		} else {
			for i := range 3 {
				o.ObjectID = strconv.Itoa(i)
				c.Observe(o)
			}
		}
		d := c.Decide(t.Context(), r)
		if d.Action != enforce.ActionBlock || d.Scope != enforce.FingerprintNet || d.TargetRef != r.FingerprintRef() {
			t.Fatal(kind, d)
		}
		authenticated := r
		authenticated.SessionRef = "office"
		if v := c.Decide(t.Context(), authenticated); v.Action != enforce.ActionAllow || v.Scope != enforce.Session {
			t.Fatal("perimeter block affected signed-in NAT peer", v)
		}
		r.UAClass = "distinct"
		if v := c.Decide(t.Context(), r); v.Action != enforce.ActionAllow {
			t.Fatal("shared network spillover", v)
		}
		r.SessionRef = d.TargetRef
		if v := c.Decide(t.Context(), r); v.Action != enforce.ActionAllow || v.Scope != enforce.Session {
			t.Fatal("scope collision", v)
		}
	}
}

func TestD09SharedNetwork(t *testing.T) {
	for _, tc := range []struct {
		name      string
		families  []string
		challenge bool
	}{
		{"office NAT", []string{"browser_chrome", "browser_firefox", "script_curl", "script_python"}, false},
		{"developer", []string{"script_curl", "script_python", "script_go"}, false},
		{"scanner and browser", []string{"scanner_nuclei", "browser_chrome"}, true},
		{"agent and script", []string{"agent_mcp", "script_curl"}, true},
		{"four non-browsers", []string{"script_go", "script_curl", "script_python", "headless_browser"}, true},
		{"same scanner", []string{"scanner_nuclei", "scanner_nuclei"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := create(t, Options{Mode: enforce.ModeEnforce})
			for i, family := range tc.families {
				d := c.Decide(t.Context(), RequestFacts{Tenant: "t", NetworkRef: "office", SessionRef: fmt.Sprintf("user%d", i), ToolFamily: family, IsChallengeEligible: true})
				if tc.challenge && i == len(tc.families)-1 {
					if d.Action != enforce.ActionChallenge || d.DetectorID != "D09" {
						t.Fatalf("%s: expected D09 challenge, got %+v", family, d)
					}
				} else if d.Action != enforce.ActionAllow || d.DetectorID == "D09" {
					t.Fatalf("%s: unexpected decision %+v", family, d)
				}
			}
		})
	}
}

func mcpRequest(t *testing.T, c *Coordinator, session, body string) RequestFacts {
	t.Helper()
	r := httptest.NewRequest("POST", "/mcp", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	f := RequestFacts{Tenant: "test", SessionRef: session, Method: r.Method, RouteTemplate: r.URL.Path, IsChallengeEligible: true}
	h := inspect.InspectRequestWithTools(r, 0, nil, func(name string) (bool, bool) {
		return c.MatchMCPOverflow(&f, name)
	})
	if err := r.Body.Close(); err != nil || !h.MCPDetected {
		t.Fatal("MCP request inspection", err)
	}
	f.SetRequestSignals(h)
	return f
}

func checkMCP(t *testing.T, c *Coordinator, r RequestFacts, action enforce.Action, reason string) {
	t.Helper()
	d := c.Decide(t.Context(), r)
	if d.Degraded || d.Action != action || d.WouldAction != action {
		t.Fatalf("expected %s, got %+v", action, d)
	}
	if reason == "" {
		if d.DetectorID != "" || len(d.ReasonCodes) > 0 {
			t.Fatal("unexpected detector", d)
		}
	} else if d.DetectorID != "D11" || len(d.ReasonCodes) != 1 || d.ReasonCodes[0] != reason {
		t.Fatal("missing D11 reason", d)
	}
}

func TestD11Budgets(t *testing.T) {
	c := create(t, Options{Mode: enforce.ModeEnforce, Timeout: time.Second})
	const read = `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"read_catalog"}}`
	const sensitive = `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"SQL_Export"}}`
	r := mcpRequest(t, c, "normal", read)
	for i := 1; i <= 60; i++ {
		switch {
		case i < 30:
			checkMCP(t, c, r, enforce.ActionAllow, "")
		case i < 60:
			checkMCP(t, c, r, enforce.ActionChallenge, enforce.MCPAbuseChallenge)
		default:
			r.PoWPassed = true
			checkMCP(t, c, r, enforce.ActionBlock, enforce.MCPToolBudgetBlock)
		}
	}
	checkMCP(t, c, RequestFacts{Tenant: r.Tenant, SessionRef: r.SessionRef, Method: "GET", RouteTemplate: "/status"}, enforce.ActionAllow, "")
	r.Tenant = "other"
	r.PoWPassed = false
	checkMCP(t, c, r, enforce.ActionAllow, "")
	r = mcpRequest(t, c, "sensitive", sensitive)
	for range 4 {
		checkMCP(t, c, r, enforce.ActionAllow, "")
	}
	checkMCP(t, c, r, enforce.ActionBlock, enforce.MCPToolBudgetBlock)
	r = mcpRequest(t, c, "mixed", "["+strings.Repeat(read+",", 4)+sensitive+"]")
	checkMCP(t, c, r, enforce.ActionAllow, "")
	r = mcpRequest(t, c, "mixed", "["+strings.Repeat(sensitive+",", 3)+sensitive+"]")
	checkMCP(t, c, r, enforce.ActionBlock, enforce.MCPToolBudgetBlock)
	s := c.Snapshot()
	if s.DetectorHits["D11"] != 33 || len(s.Findings) != 33 || len(s.ActiveBlocks) != 0 {
		t.Fatal("unexpected D11 totals", s.DetectorHits, len(s.Findings))
	}
	data, err := json.Marshal([]any{s, r, r.Response()})
	if err != nil || strings.Contains(strings.ToLower(string(data)), "sql_export") || strings.Contains(string(data), "read_catalog") {
		t.Fatal("tool name exposed", err)
	}
}

func TestD11PromptAndResourceReadsShareBudget(t *testing.T) {
	c := create(t, Options{Mode: enforce.ModeEnforce, Timeout: time.Second})
	resource := mcpRequest(t, c, "reader", `{"jsonrpc":"2.0","method":"resources/read"}`)
	prompt := mcpRequest(t, c, "reader", `{"jsonrpc":"2.0","method":"prompts/get","params":{"name":"template"}}`)
	for range 19 {
		checkMCP(t, c, resource, enforce.ActionAllow, "")
	}
	for range 20 {
		checkMCP(t, c, prompt, enforce.ActionChallenge, enforce.MCPAbuseChallenge)
	}
	checkMCP(t, c, prompt, enforce.ActionBlock, enforce.MCPToolBudgetBlock)
	prompt.SessionRef = "other"
	checkMCP(t, c, prompt, enforce.ActionAllow, "")
}

func TestD11BatchAndDiscovery(t *testing.T) {
	c := create(t, Options{Mode: enforce.ModeEnforce, Timeout: time.Second})
	const ping = `{"jsonrpc":"2.0","method":"ping"}`
	for _, tc := range []struct {
		n      int
		action enforce.Action
		reason string
	}{
		{10, enforce.ActionAllow, ""},
		{11, enforce.ActionChallenge, enforce.MCPAbuseChallenge},
		{20, enforce.ActionChallenge, enforce.MCPAbuseChallenge},
		{21, enforce.ActionBlock, enforce.MCPBatchBlock},
		{500, enforce.ActionBlock, enforce.MCPBatchBlock},
	} {
		body := "[" + strings.Repeat(ping+",", tc.n-1) + ping + "]"
		r := mcpRequest(t, c, "batch", body)
		checkMCP(t, c, r, tc.action, tc.reason)
	}
	for i, method := range []string{"tools/list", "resources/list", "prompts/list", "tools/list", "resources/list", "tools/list"} {
		r := mcpRequest(t, c, "", fmt.Sprintf(`{"jsonrpc":"2.0","method":%q}`, method))
		r.NetworkRef = "network"
		if i < 5 {
			checkMCP(t, c, r, enforce.ActionAllow, "")
		} else {
			checkMCP(t, c, r, enforce.ActionChallenge, enforce.MCPAbuseChallenge)
			r.SessionRef = "independent"
			checkMCP(t, c, r, enforce.ActionAllow, "")
		}
	}
}

func TestD11BlockedToolsAndExemptions(t *testing.T) {
	dir := t.TempDir()
	data, err := embedded.Builtin.ReadFile("behaviors.json")
	if err != nil {
		t.Fatal(err)
	}
	raw := strings.Replace(string(data), `"blocked_tools": []`, `"blocked_tools": ["private_run"]`, 1)
	if err := os.WriteFile(filepath.Join(dir, "behaviors.json"), []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	pack, err := rules.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	c := create(t, Options{Mode: enforce.ModeEnforce, Rules: pack, Timeout: time.Second})
	const call = `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"%s"}}`
	r := mcpRequest(t, c, "exact", fmt.Sprintf(call, "PRIVATE_RUN"))
	checkMCP(t, c, r, enforce.ActionBlock, enforce.MCPToolBudgetBlock)
	checkMCP(t, c, mcpRequest(t, c, "exact", fmt.Sprintf(call, "private_runner")), enforce.ActionAllow, "")
	var items []string
	for i := range 16 {
		items = append(items, fmt.Sprintf(call, fmt.Sprintf("read_%d", i)))
	}
	items = append(items, fmt.Sprintf(call, "private_run"))
	checkMCP(t, c, mcpRequest(t, c, "overflow", "["+strings.Join(items, ",")+"]"), enforce.ActionBlock, enforce.MCPToolBudgetBlock)
	r.MCPBatchSize, r.MCPToolCalls = 60, 60
	r.WorkloadClass = "authorized_batch"
	checkMCP(t, c, r, enforce.ActionAllow, "")
	r.WorkloadClass = ""
	k := enforce.Target{Tenant: r.Tenant, Scope: enforce.Session, Ref: r.SessionRef}
	if !c.AddAllowlist(k, time.Minute) {
		t.Fatal("allowlist rejected")
	}
	checkMCP(t, c, r, enforce.ActionAllow, "")
	c.RemoveAllowlist(k)
	checkMCP(t, c, mcpRequest(t, c, "exact", fmt.Sprintf(call, "read")), enforce.ActionAllow, "")
	checkMCP(t, c, r, enforce.ActionBlock, enforce.MCPBatchBlock)

	// The blocked name is queued, while the last name is checked inline.
	items[0], items[16] = items[16], items[0]
	body := "[" + strings.Join(items, ",") + "]"
	pending := mcpRequest(t, c, "reload", body)
	next, err := rules.Load("")
	if err != nil || !c.SetRules(next) {
		t.Fatal("reload", err)
	}
	checkMCP(t, c, pending, enforce.ActionBlock, enforce.MCPToolBudgetBlock)
	checkMCP(t, c, mcpRequest(t, c, "fresh", body), enforce.ActionChallenge, enforce.MCPAbuseChallenge)
}

func TestD11PreservesHardBlockPriority(t *testing.T) {
	c := create(t, Options{Mode: enforce.ModeEnforce, Timeout: time.Second})
	r := RequestFacts{Tenant: "test", SessionRef: "shared", IsChallengeEligible: true,
		MCPDetected: true, MCPBatchSize: 21, GraphQLAliases: 16}
	checkMCP(t, c, r, enforce.ActionBlock, enforce.MCPBatchBlock)
	r.GraphQLAliases = 31
	if d := c.Decide(t.Context(), r); d.Action != enforce.ActionBlock || d.DetectorID != "D10" || len(c.Snapshot().ActiveBlocks) != 1 {
		t.Fatal("D10 block lost", d)
	}
}

func TestD11SlidingWindow(t *testing.T) {
	pack, err := rules.Load("")
	if err != nil {
		t.Fatal(err)
	}
	g := pack.Behaviors().MCPGuard
	w := &worker{c: &Coordinator{mcp: make(map[*worker]*state.Cache[*mcpWindow])}}
	w.initWindows(2, 1)
	start := time.Unix(1, 0)
	r := RequestFacts{Tenant: "test", SessionRef: "one", MCPDetected: true}
	for _, tc := range []struct {
		seconds, calls int
		reason         string
	}{
		{0, 4, ""}, {30, 2, enforce.MCPAbuseChallenge}, {60, 1, ""}, {61, 3, enforce.MCPAbuseChallenge},
	} {
		now := start.Add(time.Duration(tc.seconds) * time.Second)
		r.MCPEnumCalls = tc.calls
		if got := w.mcpGuard(r, now, g); got != tc.reason {
			t.Fatalf("at %ds got %q", tc.seconds, got)
		}
	}
	for _, session := range []string{"two", "three"} {
		r.SessionRef = session
		w.mcpGuard(r, start.Add(62*time.Second), g)
	}
	cache := w.c.mcp[w]
	if cache.Len() != 2 {
		t.Fatal("cache not bounded", cache.Len())
	}
	cache.Advance(start.Add(122 * time.Second))
	if cache.Len() != 0 {
		t.Fatal("stale cache entries")
	}
}

func TestD10StreamingByteBudget(t *testing.T) {
	dir := t.TempDir()
	data, err := embedded.Builtin.ReadFile("behaviors.json")
	if err != nil {
		t.Fatal(err)
	}
	raw := strings.Replace(string(data), `"route_overrides": []`, `"challenge_bytes": 100, "block_bytes": 200, "route_overrides": [
 {"path_prefix":"/large","challenge_records":10,"block_records":20,"challenge_pages":5,"block_pages":10,"challenge_bytes":500,"block_bytes":900}]`, 1)
	if err := os.WriteFile(filepath.Join(dir, "behaviors.json"), []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	pack, err := rules.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	c := create(t, Options{Rules: pack, Mode: enforce.ModeEnforce, Timeout: time.Second})
	f := RequestFacts{Tenant: "t", SessionRef: "s", RouteTemplate: "/feed", IsChallengeEligible: true}
	observe := func(n int64) {
		r := f.Response()
		r.Status, r.BytesObserved, r.SkippedReason = 200, n, "non_json"
		c.Observe(r)
	}
	check := func(want enforce.Action, reason string) {
		t.Helper()
		d := c.Decide(context.Background(), f)
		if d.Action != want || reason != "" && !slices.Contains(d.ReasonCodes, reason) {
			t.Fatal(f.RouteTemplate, d)
		}
	}
	observe(60)
	check(enforce.ActionAllow, "")
	observe(40)
	check(enforce.ActionChallenge, enforce.ExfilChallenge)
	f.SessionRef = "other"
	check(enforce.ActionAllow, "")
	f.SessionRef = "s"
	f.RouteTemplate = "/large/feed"
	observe(200)
	check(enforce.ActionAllow, "")
	f.RouteTemplate = "/feed"
	observe(100)
	check(enforce.ActionBlock, enforce.ExfilBlock)
	f.SessionRef = "other"
	check(enforce.ActionAllow, "")
	disabled := create(t, Options{Mode: enforce.ModeEnforce, Timeout: time.Second})
	r := f.Response()
	r.Status, r.BytesObserved = 200, 1<<40
	disabled.Observe(r)
	if d := disabled.Decide(context.Background(), f); d.Action != enforce.ActionAllow {
		t.Fatal(d)
	}
}

func TestD11APIWarning(t *testing.T) {
	for _, tc := range []struct {
		warning string
		pack    *rules.Snapshot
		action  enforce.Action
		outcome string
	}{
		{"pow", nil, enforce.ActionChallenge, ""},
		{"observe", routeRules(t), enforce.ActionAllow, "warning_only"},
	} {
		t.Run(tc.warning, func(t *testing.T) {
			c := create(t, Options{Mode: enforce.ModeEnforce, Timeout: time.Second, Rules: tc.pack})
			r := mcpRequest(t, c, "", `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"read_catalog"}}`)
			r.CredentialRef = "reader"
			for range 29 {
				checkMCP(t, c, r, enforce.ActionAllow, "")
			}
			for range 30 {
				d := c.Decide(t.Context(), r)
				if d.Action != tc.action || d.WouldAction != tc.action || d.DetectorID != "D11" ||
					!slices.Equal(d.ReasonCodes, []string{enforce.MCPAbuseChallenge}) || d.Outcome != tc.outcome ||
					d.BudgetScope != "" || d.BudgetUnit != "" || d.RetryAfterSeconds != 0 || !d.ExpiresAt.IsZero() {
					t.Fatal(d)
				}
			}
			s := c.Snapshot()
			if s.DetectorHits["D11"] != 30 || s.Counters["d10_api_warnings"] != 0 || s.Counters["would_challenge"] != 0 ||
				s.RecentDecisions[len(s.RecentDecisions)-1].Outcome != tc.outcome ||
				(tc.action == enforce.ActionAllow && c.MetricsSnapshot().Challenged != 0) {
				t.Fatal(s.DetectorHits, s.Counters)
			}
			checkMCP(t, c, r, enforce.ActionBlock, enforce.MCPToolBudgetBlock)
			r.CredentialRef, r.MCPToolCalls, r.MCPResourceReads = "resource", 0, 40
			checkMCP(t, c, r, enforce.ActionBlock, enforce.MCPToolBudgetBlock)
			r.CredentialRef, r.MCPResourceReads, r.MCPBatchSize = "batch", 0, 21
			checkMCP(t, c, r, enforce.ActionBlock, enforce.MCPBatchBlock)
			r.CredentialRef, r.MCPBatchSize, r.MCPOverflowBlocked = "blocked", 11, true
			checkMCP(t, c, r, enforce.ActionBlock, enforce.MCPToolBudgetBlock)
			r.CredentialRef, r.MCPOverflowBlocked, r.MCPOverflowSensitive = "sensitive", false, 5
			checkMCP(t, c, r, enforce.ActionBlock, enforce.MCPToolBudgetBlock)
		})
	}
}

func TestD11AdvisoryPreservesOtherDecisions(t *testing.T) {
	c := create(t, Options{Mode: enforce.ModeEnforce, Timeout: time.Second, Rules: routeRules(t)})
	r := mcpRequest(t, c, "reader", `{"jsonrpc":"2.0","method":"tools/list"}`)
	r.MCPEnumCalls = 6
	r.NetworkRef, r.ToolFamily = "network", "scanner_a"
	checkMCP(t, c, r, enforce.ActionAllow, enforce.MCPAbuseChallenge)
	r.ToolFamily = "browser_chrome"
	if d := c.Decide(t.Context(), r); d.DetectorID != "D11" || d.Action != enforce.ActionChallenge {
		t.Fatal(d)
	}
	r.PageSize = 501
	if d := c.Decide(t.Context(), r); d.DetectorID != "D10" || d.Action != enforce.ActionBlock || d.Outcome != "route_limited" {
		t.Fatal(d)
	}
}
