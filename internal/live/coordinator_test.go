package live

import (
	"context"
	"fmt"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/evidence"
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
