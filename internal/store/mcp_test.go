package store_test

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/inspect"
	"github.com/0xauditx/trailglass/internal/live"
	"github.com/0xauditx/trailglass/internal/store"
)

func TestMCPSharedExportSettlement(t *testing.T) {
	for _, backend := range []string{"memory", "file", "redis"} {
		t.Run(backend, func(t *testing.T) {
			var db store.BudgetStore
			switch backend {
			case "memory":
				db = store.NewMemory(32)
			case "file":
				file, err := store.OpenFile(t.TempDir(), 32)
				if err != nil {
					t.Fatal(err)
				}
				db = file
			case "redis":
				db = store.MockRedisClient(t)
			}
			if backend != "redis" {
				t.Cleanup(func() {
					if err := db.Close(); err != nil {
						t.Error(err)
					}
				})
			}
			replica := func() *live.Coordinator {
				c, err := live.New(live.Options{Budgets: db, Mode: enforce.ModeEnforce, Timeout: time.Second})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(c.Close)
				return c
			}
			first, peer := replica(), replica()
			request := func(method string) live.RequestFacts {
				r := httptest.NewRequest("POST", "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"`+method+`"}`))
				r.Header.Set("Content-Type", "application/json")
				f := live.RequestFacts{Method: r.Method, RouteTemplate: r.URL.Path, Tenant: "test", CredentialRef: "cred_catalog"}
				f.SetRequestSignals(inspect.InspectRequest(r, 0))
				if err := r.Body.Close(); err != nil || !f.MCPDetected {
					t.Fatal(method, err)
				}
				return f
			}
			for _, method := range []string{"initialize", "ping", "tools/list", "resources/list", "notifications/initialized"} {
				if a := first.Admit(t.Context(), request(method)); a.HasLease() || a.Decision.Degraded || a.Decision.Action != enforce.ActionAllow {
					t.Fatal("unexpected control reservation", method, a.Decision)
				}
			}
			for _, method := range []string{"tools/call", "resources/read"} {
				f := request(method)
				a := first.Admit(t.Context(), f)
				if !a.HasLease() || a.Decision.Action != enforce.ActionAllow {
					t.Fatal("missing reservation", method, a.Decision)
				}
				r := f.Response()
				r.Status, r.RecordCount = 200, 250
				first.ObserveAdmission(a, r)
			}
			if a := peer.Admit(t.Context(), request("tools/call")); a.HasLease() || a.Decision.Action != enforce.ActionBlock || a.Decision.DetectorID != "D10" || a.Decision.Degraded {
				t.Fatal("settled records missing on peer", a.Decision)
			}
			if m := first.MetricsSnapshot(); m.D10SettlementErrors != 0 || m.StoreErrors != 0 {
				t.Fatal(m)
			}
		})
	}
}
