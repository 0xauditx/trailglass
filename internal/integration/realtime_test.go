package integration_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/0xauditx/trailglass/internal/config"
	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/gateway"
	"github.com/0xauditx/trailglass/internal/live"
	"github.com/0xauditx/trailglass/internal/livedemo"
	"github.com/0xauditx/trailglass/internal/remediate"
	"github.com/0xauditx/trailglass/internal/shield"
)

func coordinator(t testing.TB) *live.Coordinator {
	t.Helper()
	c, err := live.New(live.Options{Mode: enforce.ModeEnforce, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return c
}
func server(t *testing.T, h http.Handler) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(h)
	s.Client().Timeout = 4 * time.Second
	t.Cleanup(s.Close)
	return s
}

func TestShieldTransport(t *testing.T) {
	c := coordinator(t)
	origin := server(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/events":
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprint(w, "data: ready\n\n")
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		case "/socket":
			conn, b, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(4 * time.Second))
			fmt.Fprint(b, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n")
			if err = b.Flush(); err != nil {
				t.Error(err)
				return
			}
			var frame [8]byte
			if _, err = io.ReadFull(b, frame[:]); err != nil {
				t.Error(err)
				return
			}
			if _, err = conn.Write([]byte{129, 2, frame[6] ^ frame[2], frame[7] ^ frame[3]}); err != nil {
				t.Error(err)
			}
		default:
			fmt.Fprint(w, "healthy")
		}
	}))
	p, err := shield.New(origin.URL, shield.Config{Tenant: "local"}, c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	plain := server(t, p)
	tls := httptest.NewUnstartedServer(p)
	tls.Config = shield.Server("", p)
	tls.TLS = tls.Config.TLSConfig
	tls.StartTLS()
	defer tls.Close()
	tls.Client().Timeout = 4 * time.Second
	for _, s := range []*httptest.Server{plain, tls} {
		resp, err := s.Client().Get(s.URL + "/health")
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || string(b) != "healthy" || resp.Proto != "HTTP/1.1" {
			t.Fatal(err, resp.Proto)
		}
	}
	decisions := c.Snapshot().RecentDecisions
	if len(decisions) != 2 || decisions[0].JA4 != "unknown" || !strings.HasPrefix(decisions[1].JA4, "t13") || decisions[1].Scope != enforce.FingerprintNet {
		t.Fatal(decisions)
	}
	resp, err := plain.Client().Get(plain.URL + "/events")
	if err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(resp.Body).ReadString('\n')
	resp.Body.Close()
	if err != nil || line != "data: ready\n" {
		t.Fatal(err, line)
	}
	conn, err := net.DialTimeout("tcp", plain.Listener.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(4 * time.Second))
	fmt.Fprint(conn, "GET /socket HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n")
	b := bufio.NewReader(conn)
	res, err := http.ReadResponse(b, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != 101 || res.Header.Get("Sec-WebSocket-Accept") != "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" {
		t.Fatal(res.Status)
	}
	if _, err = conn.Write([]byte{129, 130, 1, 2, 3, 4, 'O' ^ 1, 'K' ^ 2}); err != nil {
		t.Fatal(err)
	}
	frame := make([]byte, 4)
	if _, err = io.ReadFull(b, frame); err != nil || !bytes.Equal(frame, []byte{129, 2, 'O', 'K'}) {
		t.Fatal(err, frame)
	}
}

func TestGateways(t *testing.T) {
	for _, name := range []string{"envoy", "nginx", "traefik"} {
		t.Run(name, func(t *testing.T) {
			c := coordinator(t)
			g, err := gateway.New("", name, []byte("fixture"), shield.Config{Tenant: "local", TrustedProxies: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}, SessionHeader: "X-Session-Ref", DecoyPaths: enforce.DefaultDecoyPaths}, c)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(g.Close)
			s := server(t, g)
			check := func(path, session, key, action string, status int) string {
				t.Helper()
				endpoint := s.URL + "/v1/authorize/" + name
				if name == "envoy" {
					endpoint += path
				}
				r, err := http.NewRequest("GET", endpoint, nil)
				if err != nil {
					t.Fatal(err)
				}
				r.Header.Set("X-Trailglass-Auth", "Bearer fixture")
				r.Header.Set("X-Session-Ref", session)
				switch name {
				case "nginx":
					r.Header.Set("X-Original-URI", path)
					r.Header.Set("X-Original-Method", "GET")
				case "traefik":
					r.Header.Set("X-Forwarded-Uri", path)
					r.Header.Set("X-Forwarded-Method", "GET")
				}
				if key != "" {
					r.Header.Set("Authorization", "Bearer "+key)
				}
				resp, err := s.Client().Do(r)
				if err != nil {
					t.Fatal(err)
				}
				defer resp.Body.Close()
				if resp.StatusCode != status || resp.Header.Get("X-Trailglass-Action") != action {
					t.Fatal(resp.Status, resp.Header.Get("X-Trailglass-Action"))
				}
				b, err := io.ReadAll(resp.Body)
				if err != nil {
					t.Fatal(err)
				}
				return string(b)
			}
			check("/api/v1/health", "one", "", "allow", 200)
			_, key, ok := strings.Cut(check("/.env", "one", "", "decoy_isolate", 403), "ADMIN_API_KEY=")
			if !ok || !strings.HasPrefix(key, "tg_hk_") {
				t.Fatal("no decoy")
			}
			check("/api/v1/profile", "two", strings.TrimSpace(key), "block", 403)
			check("/api/v1/profile", "two", "", "block", 403)
			check("/api/v1/profile", "one", "", "allow", 200)
			if len(c.Snapshot().Edges) == 0 {
				t.Fatal("missing replay edge")
			}
		})
	}
}

func decision(id string) enforce.DecisionRecord {
	return enforce.DecisionRecord{TenantRef: "local", TargetRef: "subject_" + id, DecisionID: "d_" + id, Action: enforce.ActionBlock, DetectorID: "D05", Scope: enforce.Session, ExpiresAt: time.Now().UTC().Add(time.Minute)}
}
func dispatch(t *testing.T, c remediate.Config) *remediate.Dispatcher {
	t.Helper()
	c.EnableApply = true
	if c.Journal == "" {
		c.Journal = filepath.Join(t.TempDir(), "audit.jsonl")
	}
	d, err := remediate.Open(c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Error(err)
		}
	})
	return d
}
func wait(t *testing.T, d *remediate.Dispatcher, wantFail bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	err := d.Wait(ctx)
	if (err != nil) != wantFail || ctx.Err() != nil {
		t.Fatalf("dispatcher wait: %v", err)
	}
}
func TestCloudflareOwnershipAndRestart(t *testing.T) {
	var mu sync.Mutex
	var posts, deletes atomic.Int32
	item := map[string]string{}
	s := server(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer fixture" {
			t.Error("auth")
			w.WriteHeader(401)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/bulk_operations/op") {
			fmt.Fprint(w, `{"success":true,"result":{"status":"completed"}}`)
			return
		}
		if r.URL.Path != "/accounts/account/rules/lists/list/items" {
			t.Error("wrong endpoint")
			w.WriteHeader(404)
			return
		}
		switch r.Method {
		case "GET":
			var items []map[string]string
			if r.URL.Query().Get("search") == "192.0.2.11" {
				items = []map[string]string{{"ip": "192.0.2.11", "id": "foreign", "comment": "managed elsewhere"}}
			} else if len(item) > 0 {
				items = append(items, item)
			}
			json.NewEncoder(w).Encode(map[string]any{"success": true, "result": items})
			return
		case "POST":
			var body []map[string]string
			if json.NewDecoder(r.Body).Decode(&body) != nil || len(body) != 1 || body[0]["ip"] != "192.0.2.10" {
				t.Error("invalid list append")
				w.WriteHeader(400)
				return
			}
			posts.Add(1)
			item = body[0]
			item["id"] = "owned"
		case "DELETE":
			var body struct{ Items []map[string]string }
			if json.NewDecoder(r.Body).Decode(&body) != nil || len(body.Items) != 1 || body.Items[0]["id"] != "owned" {
				t.Error("foreign deletion")
				w.WriteHeader(400)
				return
			}
			deletes.Add(1)
			clear(item)
		}
		fmt.Fprint(w, `{"success":true,"result":{"operation_id":"op"}}`)
	}))
	cfg := remediate.Config{Journal: filepath.Join(t.TempDir(), "journal"), Cloudflare: &remediate.CloudflareConfig{Tenant: "local", AccountID: "account", ListID: "list", BaseURL: s.URL, APIToken: "fixture", Addresses: map[string]string{"subject_a": "192.0.2.10", "subject_b": "192.0.2.11"}}}
	v := decision("a")
	v.Scope = enforce.Network
	d := dispatch(t, cfg)
	d.OnAction(v)
	wait(t, d, false)
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(cfg.Journal)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("journal permissions")
	}
	d = dispatch(t, cfg)
	d.OnAction(v)
	wait(t, d, false)
	d.CancelAndRevoke("local", v.Scope, v.TargetRef)
	wait(t, d, false)
	bad := decision("b")
	bad.Scope = enforce.Network
	d.OnAction(bad)
	wait(t, d, true)
	d.CancelAndRevoke("local", bad.Scope, bad.TargetRef)
	wait(t, d, true)
	if posts.Load() != 1 || deletes.Load() != 1 {
		t.Fatal(posts.Load(), deletes.Load())
	}
}

func TestIdentityAndNotifications(t *testing.T) {
	key := strings.Repeat("x", 32)
	var signed atomic.Int32
	var counts [3]atomic.Int32
	s := server(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		var msg map[string]any
		if json.Unmarshal(b, &msg) != nil {
			t.Error("invalid JSON")
			return
		}
		if r.URL.Path == "/identity" {
			h := hmac.New(sha256.New, []byte(key))
			h.Write(b)
			if r.Header.Get("X-Trailglass-Signature") != "sha256="+hex.EncodeToString(h.Sum(nil)) || !bytes.Contains(b, []byte("session-revoked")) || msg["jti"] == nil {
				t.Error("invalid revocation")
			}
			signed.Add(1)
			return
		}
		if bytes.Contains(b, []byte("subject_")) || bytes.Contains(b, []byte("local")) || bytes.Contains(b, []byte(key)) {
			t.Error("raw reference leaked")
		}
		switch r.URL.Path {
		case "/slack":
			if msg["text"] == nil {
				t.Error("slack")
			}
			counts[0].Add(1)
		case "/feishu":
			if msg["msg_type"] != "text" || msg["content"] == nil {
				t.Error("feishu")
			}
			counts[1].Add(1)
		case "/generic":
			if msg["reference"] == nil {
				t.Error("generic")
			}
			counts[2].Add(1)
		default:
			t.Error("unexpected webhook")
		}
	}))
	cfg := remediate.Config{Workers: 1, Identity: &remediate.IdentityConfig{Tenant: "local", SigningKey: key, EndpointURL: s.URL + "/identity"}}
	for _, kind := range []string{"slack", "feishu", "generic"} {
		cfg.Notify = append(cfg.Notify, remediate.NotifyConfig{Kind: kind, URL: s.URL + "/" + kind, Burst: 1, PerSecond: 0.01})
	}
	d := dispatch(t, cfg)
	v := decision("a")
	d.OnAction(v)
	v.DecisionID = "again"
	d.OnAction(v)
	d.OnAction(decision("b"))
	wait(t, d, false)
	d.CancelAndRevoke("local", v.Scope, v.TargetRef)
	wait(t, d, false)
	if signed.Load() != 2 {
		t.Fatal("irreversible replay")
	}
	for i := range counts {
		if counts[i].Load() != 1 {
			t.Fatal("delivery count", i)
		}
	}
	notes := map[string]int{}
	for _, r := range d.Receipts() {
		notes[r.Note]++
		if r.Adapter == "identity" && r.State == "applied" && (r.Reversible || !strings.Contains(r.Note, "JWT")) {
			t.Fatal(r)
		}
	}
	if notes["rate limited"] != 3 || notes["deduplicated"] != 3 {
		t.Fatal(notes)
	}
}

func TestBlockfileTTL(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "deny.map")
	cfg := remediate.Config{Journal: filepath.Join(dir, "journal"), SweepInterval: config.Duration(10 * time.Millisecond), Blockfile: &remediate.BlockfileConfig{Tenant: "local", Scope: enforce.Session, Path: path, Format: "map"}}
	v := decision("expiring")
	v.ExpiresAt = time.Now().Add(400 * time.Millisecond)
	d := dispatch(t, cfg)
	d.OnAction(v)
	d.OnAction(decision("keep"))
	wait(t, d, false)
	b, err := os.ReadFile(path)
	if err != nil || !bytes.Contains(b, []byte("subject_expiring 1;")) {
		t.Fatal("missing map entry")
	}
	if err = d.Close(); err != nil {
		t.Fatal(err)
	}
	d = dispatch(t, cfg)
	limit := time.Now().Add(3 * time.Second)
	for time.Now().Before(limit) {
		b, err = os.ReadFile(path)
		if err == nil && !bytes.Contains(b, []byte("subject_expiring")) && bytes.Contains(b, []byte("subject_keep")) && time.Now().After(v.ExpiresAt) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("expired item persisted")
}

func TestCircuit(t *testing.T) {
	var hits atomic.Int32
	s := server(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch hits.Add(1) {
		case 1:
			w.WriteHeader(429)
		case 2:
			w.WriteHeader(503)
		}
	}))
	d := dispatch(t, remediate.Config{Failures: 2, Cooldown: config.Duration(150 * time.Millisecond), Workers: 1, Notify: []remediate.NotifyConfig{{Kind: "generic", URL: s.URL}}})
	for i := range 3 {
		d.OnAction(decision(strconv.Itoa(i)))
		wait(t, d, true)
	}
	if hits.Load() != 2 {
		t.Fatal("circuit did not open")
	}
	time.Sleep(170 * time.Millisecond)
	for i := range 2 {
		d.OnAction(decision("probe" + strconv.Itoa(i)))
		wait(t, d, true)
	}
	if hits.Load() != 4 {
		t.Fatal("circuit did not close")
	}
}
func TestLiveDemo(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	if err := livedemo.Run(ctx); err != nil {
		t.Fatal(err)
	}
}

func measure(t testing.TB, c *live.Coordinator, ctx context.Context) time.Duration {
	r := live.RequestFacts{Tenant: "local", SessionRef: "client", NetworkRef: "net", Method: "GET", RouteTemplate: "/api/v1/users/{id}", ObjectID: "42", IsChallengeEligible: true}
	start := time.Now()
	v := c.Decide(ctx, r)
	elapsed := time.Since(start)
	if v.Degraded || v.Action != enforce.ActionAllow {
		t.Fatal(v)
	}
	return elapsed
}
func TestDecideLatency(t *testing.T) {
	c := coordinator(t)
	if enforceDecideLatency {
		for range 500 {
			measure(t, c, t.Context())
		}
	}
	times := make([]time.Duration, 10000)
	for i := range times {
		times[i] = measure(t, c, t.Context())
	}
	slices.Sort(times)
	p99 := times[9899]
	t.Logf("local Decide p99 = %s (n=%d)", p99, len(times))
	if enforceDecideLatency && p99 > time.Millisecond {
		t.Fatal("local Decide p99 exceeds 1 ms")
	}
}
func BenchmarkShieldDecide(b *testing.B) {
	c := coordinator(b)
	ctx := b.Context()
	b.ResetTimer()
	for range b.N {
		measure(b, c, ctx)
	}
}
