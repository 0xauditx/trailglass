package shield

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/0xauditx/trailglass/internal/console"
	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/live"
)

func fixture(t *testing.T, mode enforce.Mode, up http.HandlerFunc) (*live.Coordinator, *Proxy, *httptest.Server) {
	t.Helper()
	origin := httptest.NewServer(up)
	t.Cleanup(origin.Close)
	c, err := live.New(live.Options{Mode: mode, FailOpen: true, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	p, err := New(origin.URL, Config{Tenant: "t", SessionCookie: "sid", Difficulty: 12, DecoyPaths: enforce.DefaultDecoyPaths}, c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	s := httptest.NewServer(p)
	t.Cleanup(s.Close)
	s.Client().Timeout = 3 * time.Second
	return c, p, s
}

func get(t *testing.T, s *httptest.Server, path, session, key string) (int, http.Header, string) {
	t.Helper()
	req, err := http.NewRequest("GET", s.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Cookie", "sid="+session)
	req.Header.Set("X-Trailglass-Action", "spoof")
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	resp, err := s.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, resp.Header, string(b)
}

func TestDecoyAndHoney(t *testing.T) {
	var hits atomic.Int32
	c, _, s := fixture(t, enforce.ModeShadow, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Trailglass-Action") != "" {
			t.Error("private header reached origin")
		}
		hits.Add(1)
		io.WriteString(w, "origin")
	})
	const path = "/api/v1/internal/admin-keys"
	if code, _, b := get(t, s, path, "one", ""); code != 200 || b != "origin" {
		t.Fatal("shadow")
	}
	c.SetMode(enforce.ModeChallenge)
	code, h, b := get(t, s, path, "one", "")
	var data map[string]string
	if code != 200 || h.Get("Cache-Control") != "private, no-store" || json.Unmarshal([]byte(b), &data) != nil || !strings.HasPrefix(data["api_key"], "tg_hk_") {
		t.Fatal("decoy response")
	}
	key := data["api_key"]
	if code, _, _ := get(t, s, "/api", "two", key); code != 200 {
		t.Fatal("challenge-mode block")
	}
	c.SetMode(enforce.ModeEnforce)
	if code, _, b := get(t, s, "/api", "two", key); code != 403 || !strings.Contains(b, "decision_id") {
		t.Fatal("submission")
	}
	if code, _, _ := get(t, s, "/api", "two", ""); code != 403 {
		t.Fatal("scoped block")
	}
	if code, _, _ := get(t, s, "/api", "three", key); code != 403 {
		t.Fatal("third")
	}
	if code, _, _ := get(t, s, "/api", "one", ""); code != 200 || hits.Load() != 3 {
		t.Fatal("issuer or forwarding")
	}
	snap := c.Snapshot()
	encoded, _ := json.Marshal(snap)
	if strings.Contains(string(encoded), key) || strings.Contains(string(encoded), "sid=") || snap.Counters["marker_correlation_revocations"] != 1 || snap.DecoyIsolated != 1 {
		t.Fatal("audit or revocation")
	}
}

func TestBrowserBlockResponse(t *testing.T) {
	_, proxy, server := fixture(t, enforce.ModeEnforce, func(http.ResponseWriter, *http.Request) {
		t.Error("unexpected forwarding")
	})
	_, _, body := get(t, server, "/api/v1/internal/admin-keys", "issuer", "")
	var data map[string]string
	if err := json.Unmarshal([]byte(body), &data); err != nil || data["api_key"] == "" {
		t.Fatal("missing decoy key")
	}
	r := httptest.NewRequest("GET", "/api", nil)
	r.Header.Set("Accept", "text/html")
	r.Header.Set("Cookie", "sid=private-session")
	r.Header.Set("Authorization", "Bearer "+data["api_key"])
	w := httptest.NewRecorder()
	proxy.ServeHTTP(w, r)
	h := w.Header()
	if w.Code != 403 || h.Get("Content-Type") != "text/html; charset=utf-8" || h.Get("Cache-Control") != "private, no-store" || h.Get("X-Frame-Options") != "DENY" || h.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("missing browser block response or security headers")
	}
	page := w.Body.String()
	if !regexp.MustCompile(`<code>d_[A-Za-z0-9_-]+</code>`).MatchString(page) || !strings.Contains(page, "403 Access Blocked") {
		t.Fatal("missing support reference")
	}
	for _, private := range []string{data["api_key"], "private-session", enforce.HoneySubmit, r.RemoteAddr} {
		if strings.Contains(page, private) {
			t.Fatal("block page exposed request or detector details")
		}
	}
}

func TestSweepAndSolve(t *testing.T) {
	c, _, s := fixture(t, enforce.ModeEnforce, func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.Header.Get("Cookie"), "tg_pass") {
			t.Error("proof credential reached upstream")
		}
		if strings.HasPrefix(r.URL.Path, "/api/denied/") {
			w.WriteHeader(403)
			return
		}
		w.WriteHeader(204)
	})
	client := s.Client()
	client.Jar, _ = cookiejar.New(nil)
	for i := 1; i <= 12; i++ {
		if code, _, _ := get(t, s, fmt.Sprintf("/api/items/%d", i), "a", ""); code != 204 {
			t.Fatal(i, code)
		}
	}
	code, h, body := get(t, s, "/api/items/13", "a", "")
	token := h.Get("X-Trailglass-Challenge")
	if code != 429 || token == "" || !strings.Contains(body, token) {
		t.Fatal("challenge")
	}
	var solution string
	for i := 0; ; i++ {
		solution = strconv.Itoa(i)
		sum := sha256.Sum256([]byte(token + "." + solution))
		if binary.BigEndian.Uint16(sum[:])>>4 == 0 {
			break
		}
	}
	form := url.Values{"token": {token}, "solution": {solution}, "return": {"/api/items/13"}}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	for _, want := range []int{303, 403} {
		req, err := http.NewRequest("POST", s.URL+enforce.VerifyPath, strings.NewReader(form.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Cookie", "sid=a")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatal(resp.StatusCode)
		}
		if want == 303 && resp.Header.Get("Location") != "/api/items/13" {
			t.Fatal("return path")
		}
	}
	if code, _, _ := get(t, s, "/api/items/14", "a", ""); code != 204 {
		t.Fatal("pass cookie", code)
	}
	for i := 1; i <= 13; i++ {
		code, _, b := get(t, s, fmt.Sprintf("/api/denied/%d", i), "b", "")
		if code != 403 || (i == 13) != strings.Contains(b, "decision_id") {
			t.Fatal("denials", i, code)
		}
	}
	if snapshot := c.Snapshot(); snapshot.PoWSolved != 1 || snapshot.Blocked != 1 {
		t.Fatal("metrics")
	}
}

func TestTLSJA4(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		srv := httptest.NewUnstartedServer(nil)
		srv.EnableHTTP2 = h2
		settings := Server("", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, JA4(r)) }))
		srv.Config = settings
		srv.TLS = settings.TLSConfig
		srv.StartTLS()
		defer srv.Close()
		srv.Client().Timeout = 3 * time.Second
		previous := ""
		for range 2 {
			resp, err := srv.Client().Get(srv.URL)
			if err != nil {
				t.Fatal(err)
			}
			data, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if err != nil || !strings.HasPrefix(string(data), "t13") || h2 != (resp.ProtoMajor == 2) || previous != "" && string(data) != previous {
				t.Fatal(string(data), err, resp.Proto)
			}
			previous = string(data)
		}
	}
}

func TestStreamAndUpgrade(t *testing.T) {
	release := make(chan struct{})
	_, _, s := fixture(t, enforce.ModeEnforce, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/events" {
			w.Header().Set("Content-Type", "text/event-stream")
			io.WriteString(w, "data: first\n\n")
			w.(http.Flusher).Flush()
			select {
			case <-release:
			case <-r.Context().Done():
			}
			return
		}
		conn, buf, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(3 * time.Second))
		fmt.Fprint(buf, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		buf.Flush()
		var frame [8]byte
		if _, err := io.ReadFull(buf, frame[:]); err != nil {
			t.Error(err)
			return
		}
		conn.Write([]byte{0x81, 2, frame[6] ^ frame[2], frame[7] ^ frame[3]})
	})
	defer close(release)
	resp, err := s.Client().Get(s.URL + "/events")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if line, err := bufio.NewReader(resp.Body).ReadString('\n'); err != nil || line != "data: first\n" {
		t.Fatal("stream buffered", err)
	}
	conn, err := net.DialTimeout("tcp", s.Listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	fmt.Fprint(conn, "GET /ws HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
	buf := bufio.NewReader(conn)
	upgrade, err := http.ReadResponse(buf, nil)
	if err != nil || upgrade.StatusCode != 101 {
		t.Fatal("upgrade", err)
	}
	defer upgrade.Body.Close()
	conn.Write([]byte{0x81, 0x82, 1, 2, 3, 4, 'o' ^ 1, 'k' ^ 2})
	data := make([]byte, 4)
	if _, err := io.ReadFull(buf, data); err != nil || string(data[2:]) != "ok" {
		t.Fatal("websocket frames", err)
	}
}

func TestFailOpenAndIdentity(t *testing.T) {
	c, p, _ := fixture(t, enforce.ModeEnforce, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })
	c.Close()
	r := httptest.NewRequest("GET", "/api", nil)
	r.Header.Set("X-Forwarded-For", "192.0.2.56")
	r.Header.Set("Cookie", "sid=opaque")
	f := p.edge.Facts(r)
	if f.JA4 != "unknown" || !strings.HasPrefix(f.SessionRef, "ses_") || !strings.HasPrefix(f.NetworkRef, "net_") || p.edge.ClientIP(r) != Peer(r) {
		t.Fatal("identity")
	}
	w := httptest.NewRecorder()
	p.ServeHTTP(w, r)
	if w.Code != 204 {
		t.Fatal(w.Code)
	}
	c.AddBlock(enforce.Target{Tenant: "t", Scope: enforce.Session, Ref: f.SessionRef}, time.Minute)
	w = httptest.NewRecorder()
	p.ServeHTTP(w, r.WithContext(context.Background()))
	if w.Code != 403 {
		t.Fatal(w.Code)
	}
	if _, err := NewEdge(Config{Tenant: "t", TrustedProxies: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}, SessionHeader: "Authorization"}, c); err == nil {
		t.Fatal("credential header")
	}
}

func TestResponsePreservation(t *testing.T) {
	payload := []byte{0x1f, 0x8b, 0x08, 0x00, 0x00, 0xff, 0x01, 0x02}
	_, _, s := fixture(t, enforce.ModeEnforce, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Range") != "bytes=0-7" || r.Header.Get("Accept-Encoding") != "gzip" {
			t.Error("request changed")
		}
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("Content-Range", "bytes 0-7/200")
		w.WriteHeader(206)
		w.Write(payload)
	})
	req, err := http.NewRequest("GET", s.URL+"/file", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Range", "bytes=0-7")
	req.Header.Set("Accept-Encoding", "gzip")
	resp, err := s.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != 206 || resp.Header.Get("Content-Range") != "bytes 0-7/200" || resp.Header.Get("Content-Encoding") != "gzip" || string(data) != string(payload) {
		t.Fatal("response changed", err)
	}
}

func TestNormalizeAcceptEncoding(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"", ""}, {"identity", "identity"}, {"gzip;q=0.8", "gzip;q=0.8"},
		{"gzip, deflate, br, zstd", "gzip"}, {"GZip;Q=0.2, BR", "gzip"},
		{"br", "identity"}, {"zstd,deflate", "identity"}, {"br, *", "gzip"},
		{"br, gzip;q=0, *", "identity"}, {"br, *;q=0, gzip", "gzip"},
		{"br, identity;q=0", "br, identity;q=0"},
		{"br, gzip;q=bad", "identity"}, {"br, x-gzip", "identity"},
	} {
		h := http.Header{}
		if tc.in != "" {
			h.Set("Accept-Encoding", tc.in)
		}
		normalizeAcceptEncoding(h)
		if got := h.Get("Accept-Encoding"); got != tc.want {
			t.Errorf("%q got %q want %q", tc.in, got, tc.want)
		}
	}
	_, p, _ := fixture(t, enforce.ModeShadow, func(w http.ResponseWriter, r *http.Request) {})
	for _, tc := range []struct{ method, upgrade, want string }{
		{"POST", "", "gzip"}, {"GET", "", "gzip"}, {"GET", "websocket", "br"}, {"HEAD", "", "br"}, {"PUT", "", "br"},
	} {
		req := httptest.NewRequest(tc.method, "http://example.test/api", nil)
		req.Header.Add("Accept-Encoding", "br")
		req.Header.Add("Accept-Encoding", "gzip")
		if tc.upgrade != "" {
			req.Header.Set("Upgrade", tc.upgrade)
		}
		out := req.Clone(t.Context())
		p.proxy.Rewrite(&httputil.ProxyRequest{In: req, Out: out})
		if out.Header.Get("Accept-Encoding") != tc.want || req.Header.Get("Accept-Encoding") != "br" {
			t.Fatal(tc)
		}
	}
}

func TestUpstreamErrors(t *testing.T) {
	c, err := live.New(live.Options{Mode: enforce.ModeShadow, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	untrusted := httptest.NewUnstartedServer(http.NotFoundHandler())
	untrusted.Config.ErrorLog = log.New(io.Discard, "", 0)
	untrusted.StartTLS()
	defer untrusted.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/canceled" {
			cancel()
		}
		select {
		case <-r.Context().Done():
		case <-time.After(3 * time.Second):
			t.Error("upstream request was not interrupted")
		}
	}))
	defer slow.Close()
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if err := closed.Close(); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	defer slog.SetDefault(previous)
	for _, tc := range []struct{ reason, url string }{
		{"connect", "http://" + closed.Addr().String()},
		{"tls", untrusted.URL},
		{"timeout", slow.URL},
		{"canceled", slow.URL},
	} {
		t.Run(tc.reason, func(t *testing.T) {
			p, err := New(tc.url, Config{Tenant: "test"}, c)
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close()
			if tc.reason == "timeout" {
				p.transport.ResponseHeaderTimeout = 50 * time.Millisecond
			}
			reqCtx, stop := context.WithTimeout(ctx, 2*time.Second)
			defer stop()
			req := httptest.NewRequestWithContext(reqCtx, "GET", "/"+tc.reason+"?private=value", nil)
			req.Header.Set("Authorization", "Bearer secret")
			w := httptest.NewRecorder()
			logs.Reset()
			p.ServeHTTP(w, req)
			if w.Code != 502 || w.Body.String() != "bad gateway\n" || c.Snapshot().UpstreamErrors[tc.reason] != 1 {
				t.Fatalf("unexpected response or counters: %d %v", w.Code, c.Snapshot().UpstreamErrors)
			}
			var entry map[string]any
			if json.Unmarshal(logs.Bytes(), &entry) != nil || len(entry) != 4 || entry["reason"] != tc.reason || entry["msg"] != "upstream request failed" {
				t.Error("expected one log with only timestamp, level, fixed message and reason")
			}
		})
	}
	if classifyUpstreamError(&net.OpError{Op: "dial", Err: &net.DNSError{IsNotFound: true}}) != "dns" ||
		classifyUpstreamError(fmt.Errorf("wrapped: %w", context.DeadlineExceeded)) != "timeout" ||
		classifyUpstreamError(io.ErrUnexpectedEOF) != "other" {
		t.Fatal("incorrect wrapped error classification")
	}
	c.RecordUpstreamError("private.example/path")
	metrics, err := console.MetricsServer(":0", c, nil)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	metrics.Handler.ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
	body := w.Body.String()
	const metric = "trailglass_live_upstream_errors_total"
	if strings.Count(body, metric+"{") != 6 || strings.Contains(body, "private.example") || !strings.Contains(body, "# TYPE "+metric+" counter\n") {
		t.Fatal("unexpected upstream metric labels")
	}
	for reason, count := range map[string]int{"dns": 0, "connect": 1, "tls": 1, "timeout": 1, "canceled": 1, "other": 1} {
		if !strings.Contains(body, fmt.Sprintf("%s{reason=%q} %d\n", metric, reason, count)) {
			t.Errorf("wrong %s counter", reason)
		}
	}
}

func TestUpstreamTLSAndPreserveHost(t *testing.T) {
	c, err := live.New(live.Options{Mode: enforce.ModeShadow, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	dir := t.TempDir()
	write := func(name, typ string, der []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	clientCert := write("client.crt", "CERTIFICATE", der)
	clientKey := write("client.key", "PRIVATE KEY", pk)
	client, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	for _, mutual := range []bool{false, true} {
		origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if mutual && (len(r.TLS.VerifiedChains) == 0 || !r.TLS.VerifiedChains[0][0].Equal(client)) {
				t.Error("client identity not verified")
			}
			fmt.Fprint(w, r.Host)
		}))
		if mutual {
			pool := x509.NewCertPool()
			pool.AddCert(client)
			origin.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool, MinVersion: tls.VersionTLS12}
		}
		origin.StartTLS()
		defer origin.Close()
		cfg := Config{Tenant: "test", UpstreamCAFile: write("ca.crt", "CERTIFICATE", origin.Certificate().Raw), PreserveHost: mutual}
		if mutual {
			cfg.UpstreamTLSCert, cfg.UpstreamTLSKey = clientCert, clientKey
		}
		p, err := New(origin.URL, cfg, c)
		if err != nil {
			t.Fatal(err)
		}
		defer p.Close()
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		req := httptest.NewRequestWithContext(ctx, "GET", "/", nil)
		req.Host = "Public.Example:8443"
		w := httptest.NewRecorder()
		p.ServeHTTP(w, req)
		want := origin.Listener.Addr().String()
		if cfg.PreserveHost {
			want = req.Host
		}
		if w.Code != 200 || w.Body.String() != want || p.transport.TLSClientConfig.MinVersion != tls.VersionTLS12 {
			t.Errorf("unexpected HTTPS response, mTLS=%t: %d %q", mutual, w.Code, w.Body.String())
		}
	}
	for _, cfg := range []Config{
		{UpstreamCAFile: clientKey}, {UpstreamTLSCert: clientCert}, {UpstreamTLSKey: clientKey},
		{UpstreamTLSCert: clientCert, UpstreamTLSKey: clientCert},
	} {
		cfg.Tenant = "test"
		if p, err := New("https://example.test", cfg, c); err == nil {
			p.Close()
			t.Fatal("invalid upstream TLS settings accepted")
		}
	}
}
