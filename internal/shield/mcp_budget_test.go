package shield

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/live"
	"github.com/0xauditx/trailglass/internal/rules"
	"github.com/0xauditx/trailglass/internal/store"
)

func toolCall(tool string) string {
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":9007199254740993,"method":"tools/call","params":{"name":%q}}`, tool)
}

func rpcPost(body, accept string) *http.Request {
	r := httptest.NewRequest("POST", "/mcp", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-API-Key", "test-key")
	if accept != "" {
		r.Header.Set("Accept", accept)
	}
	return r
}

func TestMCPToolIsolationAndAllowance(t *testing.T) {
	pack, err := rules.Load("")
	if err != nil {
		t.Fatal(err)
	}
	pack = pack.WithBudgetDefaults(true, 500, 0)
	db := store.NewMemory(64)
	defer db.Close()
	c, err := live.New(live.Options{Rules: pack, Mode: enforce.ModeEnforce, Budgets: db, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.EnableBudgetView()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":9007199254740993,"result":{"structuredContent":{"items":[%s{}]}}}`, strings.Repeat("{},", 49))
	}))
	defer upstream.Close()
	proxy, err := New(upstream.URL, Config{Rules: pack, Tenant: "test", CredentialHeaders: []string{"default"}}, c)
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	send := func(body string, status int) {
		t.Helper()
		w := httptest.NewRecorder()
		proxy.ServeHTTP(w, rpcPost(body, ""))
		if w.Code != status || status == 429 && (!strings.Contains(w.Body.String(), "export_budget_exhausted") || w.Header().Get("Retry-After") == "") {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	customers, orders := toolCall("list_customers"), toolCall("get_order")
	for range 10 {
		send(customers, 200)
	}
	send(customers, 429)
	send(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, 200)
	for range 10 {
		send(orders, 200)
	}
	send(orders, 429)
	// A resource export still uses the base route. Even exhausting that
	// route must not stop control traffic.
	read := `{"jsonrpc":"2.0","id":2,"method":"resources/read"}`
	for range 10 {
		send(read, 200)
	}
	send(read, 429)
	for _, method := range []string{"initialize", "notifications/initialized", "tools/list", "resources/list"} {
		send(fmt.Sprintf(`{"jsonrpc":"2.0","method":%q}`, method), 200)
	}
	send(`{"jsonrpc":"2.0","id":3,"method":"custom/export"}`, 429)
	snap := c.Budgets()
	const route = "/mcp/tool/list_customers"
	var ref string
	for _, r := range snap.Rows {
		if r.RouteTemplate == route && r.CanAllow && r.RecordsObserved == 500 {
			ref = r.ClientRef
		}
	}
	if ref == "" {
		t.Fatal("missing exhausted tool row")
	}
	if _, err := c.CreateRouteAllowance("test", snap.RulesHash, ref, route, "test", time.Minute); err != nil {
		t.Fatal(err)
	}
	send(customers, 200)
	send(orders, 429)
	send(read, 429)
}

func TestMCPDenialTransport(t *testing.T) {
	pack := originalBudgetRules(t).WithBudgetDefaults(true, 3, 0)
	c, err := live.New(live.Options{Rules: pack, Mode: enforce.ModeEnforce, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	blocked := toolCall("original_deny")
	// A page-size denial does not require a previous observation.
	for _, tc := range []struct {
		format, body, accept string
		external             bool
		status, code         int
	}{
		{"", blocked, "", false, 403, 0},
		{"http", blocked, "", false, 403, 0},
		{"jsonrpc", blocked, "", true, 403, 0},
		{"jsonrpc", blocked, "text/event-stream", false, 403, 0},
		{"jsonrpc", blocked, "*/*, application/json;q=0", false, 403, 0},
		{"jsonrpc", blocked, "text/event-stream, application/json", false, 200, -32003},
		{"jsonrpc", "[" + blocked + "]", "", false, 403, 0},
		{"jsonrpc", strings.Replace(blocked, `"id":9007199254740993,`, "", 1), "", false, 403, 0},
		{"jsonrpc", toolCall("read"), "application/*", false, 200, -32029},
		{"jsonrpc", "[" + toolCall("read") + "]", "", false, 429, 0},
		{"http", toolCall("read"), "", false, 429, 0},
	} {
		e, err := NewEdge(Config{Rules: pack, Tenant: "test", MCPErrorFormat: tc.format}, c)
		if err != nil {
			t.Fatal(err)
		}
		req := rpcPost(tc.body, tc.accept)
		if !strings.Contains(tc.body, "original_deny") {
			req.URL.RawQuery = "limit=4"
		}
		w := httptest.NewRecorder()
		_, allowed := e.Authorize(w, req, 429, tc.external)
		if allowed || w.Code != tc.status {
			t.Fatal(tc, w.Code, w.Body.String())
		}
		if tc.code == 0 {
			if strings.Contains(w.Body.String(), "jsonrpc") {
				t.Fatal("unexpected RPC error")
			}
			continue
		}
		var result struct {
			JSONRPC string
			ID      json.RawMessage
			Error   struct {
				Code    int
				Message string
				Data    struct {
					Error    string
					Decision string `json:"decision_id"`
				}
			}
		}
		h := w.Header()
		if json.Unmarshal(w.Body.Bytes(), &result) != nil || result.JSONRPC != "2.0" || string(result.ID) != "9007199254740993" ||
			result.Error.Code != tc.code || result.Error.Message == "" || result.Error.Data.Decision == "" || result.Error.Data.Decision != h.Get("X-Trailglass-Decision") ||
			h.Get("Cache-Control") != "private, no-store" || h.Get("Content-Type") != "application/json" {
			t.Fatal(w.Body.String(), h)
		}
		if tc.code == -32003 && result.Error.Data.Error != "mcp_tool_blocked" {
			t.Fatal(w.Body.String())
		}
		if tc.code == -32029 && (result.Error.Data.Error != "export_request_too_large" || h.Get("Retry-After") != "" || h.Get("X-Trailglass-Budget-Unit") != "request_too_large") {
			t.Fatal(w.Body.String(), h)
		}
	}
}

func TestMCPJSONRPCRecordLimit(t *testing.T) {
	pack := originalBudgetRules(t).WithBudgetDefaults(true, 1, 0)
	c, err := live.New(live.Options{Rules: pack, Mode: enforce.ModeEnforce, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	e, err := NewEdge(Config{Rules: pack, Tenant: "test", MCPErrorFormat: "jsonrpc"}, c)
	if err != nil {
		t.Fatal(err)
	}
	body := strings.Replace(toolCall("read"), "9007199254740993", `"rpc\\\"id"`, 1)
	f, allowed, a := e.AuthorizeAdmission(httptest.NewRecorder(), rpcPost(body, ""), 429, false)
	if !allowed {
		t.Fatal(a.Decision)
	}
	resp := f.Response()
	resp.Status, resp.RecordCount = 200, 1
	c.ObserveAdmission(a, resp)
	w := httptest.NewRecorder()
	_, allowed = e.Authorize(w, rpcPost(body, ""), 429, false)
	var got struct {
		ID    string
		Error struct {
			Code    int
			Message string
			Data    struct {
				Retry              int `json:"retry_after"`
				Error, Scope, Unit string
			}
		}
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	d := got.Error.Data
	if allowed || w.Code != 200 || got.ID != "rpc\\\"id" || got.Error.Code != -32029 || !strings.Contains(got.Error.Message, "retry after") ||
		d.Error != "export_budget_exhausted" || d.Scope != "route" || d.Unit != "records" || d.Retry <= 0 || strconv.Itoa(d.Retry) != w.Header().Get("Retry-After") ||
		w.Header().Get("X-Trailglass-Budget-Scope") != d.Scope || w.Header().Get("X-Trailglass-Budget-Unit") != d.Unit {
		t.Fatal(w.Body.String(), w.Header())
	}
}
