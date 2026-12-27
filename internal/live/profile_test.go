package live

import (
	"encoding/json"
	"hash/maphash"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/0xauditx/trailglass/internal/enforce"
)

func TestProfileSessionWindows(t *testing.T) {
	for _, mode := range []enforce.Mode{enforce.ModeShadow, enforce.ModeChallenge, enforce.ModeEnforce} {
		c := create(t, Options{Mode: mode, QueueSize: 512})
		f := RequestFacts{Tenant: "test", SessionRef: "private-session", RouteTemplate: "/api/items/{id}", RawPath: "/api/items/123?name=private", ObjectID: "private-object"}
		for i := 1; i <= 100; i++ {
			f.SessionRef = "private-session" + strconv.Itoa(i)
			f.PaginationStep = "private-step"
			r := f.Response()
			r.Status, r.RecordCount = 200, i
			c.Observe(r)
			if i == 100 {
				r.RecordCount = 400
				c.Observe(r)
				r.paginationStep = "other-step"
				c.Observe(r)
			}
		}
		for _, r := range []ResponseFacts{
			{Status: 200, SkippedReason: "non_json"}, {Status: 200, SkippedReason: "unsupported_encoding"},
			{Status: 403, RecordCount: 9999}, {Status: 200, RecordCount: 9999, TrustedViolation: true},
			{Status: 200, RecordCount: 9999, WorkloadClass: "authorized_batch"},
		} {
			r.Tenant, r.SessionRef, r.RouteTemplate = f.Tenant, f.SessionRef, f.RouteTemplate
			c.Observe(r)
		}
		s := c.Profile()
		want := RouteProfile{RouteTemplate: f.RouteTemplate, Samples: 100, P50Records: 50, P95Records: 95, P99Records: 99, MaxRecords: 900, P95Pages: 1, MaxPages: 2, CompleteResponses: 102, SkippedResponses: 2}
		if len(s.Routes) != 1 || s.Routes[0] != want {
			t.Fatalf("%s: %+v", mode, s)
		}
		data, err := json.Marshal(s)
		if err != nil || strings.Contains(string(data), "private") {
			t.Fatal("profile leaked request data")
		}
	}
}

func TestProfileBoundsAndExpiry(t *testing.T) {
	var p profiler
	seed := maphash.MakeSeed()
	now := time.Now()
	r := ResponseFacts{Status: 200, RecordCount: 1, Tenant: "test", RouteTemplate: "/items"}
	for i := range profileWindows + 1 {
		if i == 0 {
			r.RecordCount = 99
		} else {
			r.RecordCount = 1
		}
		p.observe(r, "same", now.Add(time.Duration(i)*time.Minute), time.Minute, seed)
	}
	b := p.routes[r.RouteTemplate]
	if len(b.windows) != profileWindows || len(b.current) != 1 || b.windows[0].records != 1 {
		t.Fatal("window not expired or evicted")
	}
	for i := range profileRoutes + 1 {
		r.RouteTemplate = "/r" + strconv.Itoa(i)
		p.observe(r, "same", now, time.Minute, seed)
	}
	if len(p.routes) != profileRoutes || p.routes["/items"] != nil {
		t.Fatal("unbounded route count")
	}
	for _, raw := range []string{"", "/items/123", "/items/a@example.test", "/items?q=private", "/" + strings.Repeat("x", 1024)} {
		if validTemplate(raw) {
			t.Fatal("unsafe template")
		}
	}
}

func TestProfileTenantAndFingerprintSeparation(t *testing.T) {
	c := create(t, Options{})
	for _, tenant := range []string{"first", "second"} {
		for _, fp := range []string{"a", "b"} {
			c.Observe(ResponseFacts{Status: 200, Tenant: tenant, FingerprintRef: fp, RouteTemplate: "/users", RecordCount: 17})
		}
	}
	got := c.Profile().Routes
	if len(got) != 1 || got[0].Samples != 4 || got[0].MaxRecords != 17 {
		t.Fatal(got)
	}
}

func TestProfileBytesAndInspectionQuality(t *testing.T) {
	c := create(t, Options{QueueSize: 128})
	for i := 1; i <= 20; i++ {
		r := ResponseFacts{Tenant: "t" + strconv.Itoa(i), SessionRef: "s", RouteTemplate: "/feed", Status: 200, BytesObserved: int64(i * 100)}
		if i == 20 {
			r.SkippedReason = "non_json"
		}
		c.Observe(r)
		if i == 19 {
			r.Truncated = true
			r.BytesObserved = 50
			c.Observe(r)
		}
	}
	got := c.Profile().Routes
	if len(got) != 1 || got[0].Samples != 19 || got[0].CompleteResponses != 19 || got[0].TruncatedResponses != 1 || got[0].SkippedResponses != 1 || got[0].P95Bytes != 1950 || got[0].MaxBytes != 2000 {
		t.Fatal(got)
	}
}

func TestProfileExcludesD10ExemptExports(t *testing.T) {
	c := create(t, Options{})
	r := ResponseFacts{Tenant: "t", SessionRef: "reader", RouteTemplate: "/api/items", Status: 200, RecordCount: 10}
	c.Observe(r)
	r.ExemptDetectors = []string{"D10"}
	r.RecordCount = 500
	c.Observe(r)
	r.RouteTemplate = "/api/batch"
	c.Observe(r)
	if rows := c.Profile().Routes; len(rows) != 1 || rows[0].RouteTemplate != "/api/items" || rows[0].MaxRecords != 10 || rows[0].CompleteResponses != 1 {
		t.Fatal(rows)
	}
}
