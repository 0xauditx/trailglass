package eval

import (
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/shield"
)

// Bind explicitly so httptest cannot fall back to IPv6. Neither the clients
// nor the proxy take a destination from flags, headers or redirect responses.
func loopback(h http.Handler, tls bool) (*httptest.Server, error) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	s := &httptest.Server{Listener: ln, Config: shield.Server(ln.Addr().String(), h)}
	s.Config.ReadTimeout, s.Config.WriteTimeout = 5*time.Second, 5*time.Second
	if tls {
		s.TLS, s.EnableHTTP2 = s.Config.TLSConfig, true
		s.StartTLS()
	} else {
		s.Start()
	}
	s.Client().Timeout = 5 * time.Second
	s.Client().CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return s, nil
}

type origin struct {
	hits, records atomic.Int64
	graphqlBody   atomic.Value
}

func (o *origin) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	o.hits.Add(1)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Eval-Origin", "1")
	var payload any
	var records int
	switch r.Method + " " + r.URL.Path {
	case "GET /api/v2/health":
		payload = map[string]string{"status": "healthy"}
	case "GET /api/v2/profile":
		payload = map[string]string{"id": "user-42", "role": "analyst"}
	case "GET /api/v2/customers", "GET /api/v2/orders":
		q := r.URL.Query()
		page, ep := strconv.Atoi(q.Get("page"))
		limit, el := strconv.Atoi(q.Get("limit"))
		if ep != nil || el != nil || page < 1 || page > 100000 || limit < 1 || limit > 1000 {
			w.WriteHeader(400)
			io.WriteString(w, `{"error":"invalid pagination"}`)
			return
		}
		kind := strings.TrimPrefix(r.URL.Path, "/api/v2/")
		rows := make([]map[string]any, limit)
		for i := range rows {
			id := (page-1)*limit + i + 1
			if kind == "customers" {
				rows[i] = map[string]any{"id": id, "email": fmt.Sprintf("customer%d@example.test", id),
					"phone": fmt.Sprintf("+1-202-555-01%02d", id%100), "balance": float64(175*id) / 100}
			} else {
				rows[i] = map[string]any{"id": id, "status": "fulfilled", "total": float64(399*id) / 100}
			}
		}
		payload, records = map[string]any{kind: rows, "page": page, "limit": limit}, len(rows)
	case "POST /mcp":
		b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 16<<10))
		if err != nil || !json.Valid(b) {
			w.WriteHeader(400)
			return
		}
		payload = json.RawMessage(`{"jsonrpc":"2.0","id":1,"result":{"content":[]}}`)
	case "POST /graphql":
		b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 16<<10))
		var req struct{ Query string }
		if err != nil || json.Unmarshal(b, &req) != nil || req.Query == "" {
			w.WriteHeader(400)
			io.WriteString(w, `{"error":"invalid query"}`)
			return
		}
		o.graphqlBody.Store(string(b))
		payload, records = graphqlResponse(req.Query)
	default:
		w.WriteHeader(404)
		io.WriteString(w, `{"error":"Not Found"}`)
		return
	}
	var err error
	if strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") && r.URL.Path == "/api/v2/customers" {
		w.Header().Set("Content-Encoding", "gzip")
		gz := gzip.NewWriter(w)
		err = errors.Join(json.NewEncoder(gz).Encode(payload), gz.Close())
	} else {
		err = json.NewEncoder(w).Encode(payload)
	}
	if err == nil {
		o.records.Add(int64(records))
	}
}

// Model just the query shapes used here. A Relay edge and its node describe
// one record even if the query requests both representations.
var customerAlias = regexp.MustCompile(`\b([_A-Za-z][_A-Za-z0-9]*)\s*:\s*customers\b`)

func graphqlResponse(query string) (any, int) {
	data := map[string]any{}
	aliases := customerAlias.FindAllStringSubmatch(query, -1)
	switch {
	case strings.Contains(query, "__schema"):
		data["__schema"] = map[string]any{"types": []map[string]string{{"name": "Customer"}, {"name": "Order"}}}
	case len(aliases) > 0:
		for i, match := range aliases {
			node := map[string]any{"id": i + 1}
			data[match[1]] = map[string]any{"nodes": []any{node}, "edges": []any{map[string]any{"node": node}}}
		}
	default:
		data["viewer"] = map[string]string{"id": "user-42", "role": "analyst"}
	}
	return map[string]any{"data": data}, len(aliases)
}

type receiver struct {
	mu           sync.Mutex
	items        []map[string]string
	sessionBlock chan string
	mcpAlerts    atomic.Int64
}

func (m *receiver) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	defer m.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	const lists = "/accounts/local/rules/lists/"
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	switch r.Method + " " + r.URL.Path {
	case "POST /notify":
		var msg struct{ Action, Scope, Reference, Detector, Lifecycle string }
		if dec.Decode(&msg) != nil || msg.Action != "block" || msg.Reference == "" {
			w.WriteHeader(400)
			return
		}
		if msg.Scope == string(enforce.Session) {
			if msg.Detector == "D11" && msg.Lifecycle == "single_request" {
				m.mcpAlerts.Add(1)
			}
			select {
			case m.sessionBlock <- msg.Reference:
			default: // Only the first delivery matters for the response-time assertion.
			}
		}
		w.WriteHeader(204)
	case "GET " + lists + "deny/items":
		json.NewEncoder(w).Encode(map[string]any{"success": true, "result": m.items})
	case "POST " + lists + "deny/items":
		var items []map[string]string
		if dec.Decode(&items) != nil || len(items) != 1 || items[0]["ip"] != sweepIP || items[0]["comment"] == "" {
			w.WriteHeader(400)
			return
		}
		items[0]["id"] = "entry"
		m.items = items
		io.WriteString(w, `{"success":true,"result":{"operation_id":"update"}}`)
	case "GET " + lists + "bulk_operations/update":
		io.WriteString(w, `{"success":true,"result":{"status":"completed"}}`)
	default:
		w.WriteHeader(404)
	}
}
