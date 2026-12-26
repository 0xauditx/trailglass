package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/0xauditx/trailglass/internal/config"
	embedded "github.com/0xauditx/trailglass/rules"
)

func TestRuntimeFlags(t *testing.T) {
	path := filepath.Join(t.TempDir(), "runtime.json")
	if err := os.WriteFile(path, []byte(`{"listen":"127.0.0.1:9090","tenant":"fixture","mode":"shadow","enable_simulated_writes":true,"decoy_paths":["/trap"],"trusted_proxies":["127.0.0.1/32"]}`), 0600); err != nil {
		t.Fatal(err)
	}
	r, _, err := runtimeFlags("shield", []string{"--mode=enforce", "--runtime-config", path, "--enable-simulated-writes=false", "--decoy-paths=", "--fail-open=false"})
	if err != nil || r.Mode != "enforce" || r.EnableSimulatedWrites || r.FailOpen || r.DecoyPaths == nil || len(r.DecoyPaths) != 0 || r.Tenant != "fixture" || r.Listen != "127.0.0.1:9090" || len(r.TrustedProxies) != 1 {
		t.Fatal("explicit CLI values did not override runtime defaults", err)
	}
}

func TestRuntimeStoreAndMetricsFlags(t *testing.T) {
	path := filepath.Join(t.TempDir(), "runtime.json")
	if err := os.WriteFile(path, []byte(`{"store_url_file":"url","metrics_listen":":9090"}`), 0600); err != nil {
		t.Fatal(err)
	}
	for _, cmd := range []string{"shield", "authorize"} {
		r, _, err := runtimeFlags(cmd, []string{"--runtime-config", path, "--store-url-file=secret", "--metrics-listen=:9191"})
		if err != nil || r.StoreURLFile != "secret" || r.StoreURL != "" || r.MetricsListen != ":9191" {
			t.Fatal(cmd, "store and metrics overrides failed", err)
		}
		for _, args := range [][]string{
			{"--store-url-file=-"},
			{"--store-url-file=secret", "--store-url=redis://localhost:6379"},
			{"--runtime-config", path, "--store-url=redis://localhost:6379"},
		} {
			if _, _, err := runtimeFlags(cmd, args); !errors.Is(err, invalid) {
				t.Fatal(cmd, "invalid store source accepted")
			}
		}
	}
}

func TestRuntimeRedisFlags(t *testing.T) {
	path := filepath.Join(t.TempDir(), "runtime.json")
	if err := os.WriteFile(path, []byte(`{"store_url_file":"url","store_pool_size":8,"store_ca_file":"old"}`), 0600); err != nil {
		t.Fatal(err)
	}
	for _, cmd := range []string{"shield", "authorize"} {
		r, _, err := runtimeFlags(cmd, []string{"--runtime-config", path, "--store-pool-size=16", "--store-ca-file=ca", "--store-tls-cert=cert", "--store-tls-key=key"})
		opts := redisOptions(r, time.Second)
		if err != nil || opts.PoolSize != 16 || opts.CAFile != "ca" || opts.TLSCertFile != "cert" || opts.TLSKeyFile != "key" || opts.Timeout != time.Second {
			t.Fatal(cmd, "Redis overrides failed", err)
		}
		for _, args := range [][]string{
			{"--store-pool-size=-1"}, {"--store-pool-size=129"}, {"--store-ca-file=-"},
			{"--store-tls-cert=cert"}, {"--store-tls-key=key"},
			{"--store-tls-cert=-", "--store-tls-key=key"}, {"--store-tls-cert=cert", "--store-tls-key=-"},
			{"--store-url=redis://localhost:6379", "--store-ca-file=ca"},
		} {
			if _, _, err := runtimeFlags(cmd, args); !errors.Is(err, invalid) {
				t.Fatal(cmd, "invalid Redis flags accepted", args)
			}
		}
	}
}

func TestRuntimeStoreFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store_url")
	r := config.RuntimeConfig{StoreURLFile: path}
	write := func(value string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, value := range []string{"", " \t\r\n", strings.Repeat("x", 4097)} {
		write(value)
		if _, _, err := openRealtimeStore(t.Context(), r); !errors.Is(err, invalid) {
			t.Fatal("empty or oversized Redis file was not rejected")
		}
	}
	write("invalid-url-sentinel")
	if _, _, err := openRealtimeStore(t.Context(), r); err == nil || strings.Contains(err.Error(), "sentinel") {
		t.Fatal("invalid Redis URL must fail without echoing file content")
	}

	// OpenRedis verifies PING before returning the store.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	write(" \tredis://" + ln.Addr().String() + "\r\n")
	done := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err == nil {
			defer conn.Close()
			const ping = "*1\r\n$4\r\nPING\r\n"
			buf := make([]byte, len(ping))
			if err = conn.SetDeadline(time.Now().Add(time.Second)); err == nil {
				_, err = io.ReadFull(conn, buf)
			}
			if err == nil && string(buf) != ping {
				err = errors.New("expected Redis PING")
			}
			if err == nil {
				_, err = io.WriteString(conn, "+PONG\r\n")
			}
		}
		done <- err
	}()
	db, backend, err := openRealtimeStore(t.Context(), r)
	ln.Close()
	serverErr := <-done
	if err != nil || serverErr != nil || backend != "redis" {
		t.Fatal("Redis handshake failed", err, serverErr)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestHelmDeploymentSecretsAndProbes(t *testing.T) {
	data, err := os.ReadFile("../../charts/trailglass/templates/deployment.yaml")
	if err != nil {
		t.Fatal(err)
	}
	src := string(data)
	if strings.Contains(src, "STORE_URL") || strings.Contains(strings.ReplaceAll(src, "--store-url-file=", ""), "--store-url") ||
		strings.Contains(src, "env:") || strings.Contains(src, "envFrom:") {
		t.Fatal("Redis URL must never appear in the environment or arguments")
	}
	for _, want := range []string{
		"--store-url-file=/var/run/trailglass/store/", "--metrics-listen=:",
		"--store-ca-file=/var/run/trailglass/store-ca/",
		"--store-tls-cert=/var/run/trailglass/store-tls/",
		"--store-tls-key=/var/run/trailglass/store-tls/",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("deployment missing %q", want)
		}
	}
	for _, name := range []string{"store", "store-ca", "store-tls", "upstream-ca", "upstream-tls"} {
		if !strings.Contains(src, "mountPath: /var/run/trailglass/"+name+"\n              readOnly: true") {
			t.Errorf("missing read-only mount for %s", name)
		}
	}
	if strings.Count(src, "defaultMode: 0400") != 5 {
		t.Fatal("all Redis and upstream TLS Secret volumes must use mode 0400")
	}
	if strings.Count(src, "path: /healthz\n              port: metrics") != 1 ||
		strings.Count(src, "path: /readyz\n              port: metrics") != 1 || strings.Count(src, "tcpSocket:") != 2 {
		t.Fatal("both probes must use metrics HTTP health checks or TCP when disabled")
	}
}

// Run the real CLI in a child so signals and process restarts are isolated
// from other tests and the parent never inherits its signal handlers.
func TestRuntimeWorker(t *testing.T) {
	if os.Getenv("TRAILGLASS_TEST_CHILD") != "yes" {
		return
	}
	if err := run([]string{"shield", "--drain-delay=1", "--shutdown-timeout=2", "--listen", os.Getenv("TG_TEST_LISTEN"), "--metrics-listen", os.Getenv("TG_TEST_METRICS"), "--upstream", os.Getenv("TG_TEST_ORIGIN"), "--rules-dir", os.Getenv("TG_TEST_RULES"), "--state-dir", os.Getenv("TG_TEST_STATE"), "--mode=enforce", "--enable-simulated-writes", "--session-cookie=sid"}); err != nil {
		t.Fatal(err)
	}
}

func TestRuntimeSIGHUPAndRestart(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	defer origin.Close()
	dir, state := t.TempDir(), t.TempDir()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Timeout: time.Second}
	defer client.CloseIdleConnections()
	var base, metricsBase string
	probe := func(path string) int {
		t.Helper()
		resp, err := client.Get(metricsBase + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	start := func() *exec.Cmd {
		t.Helper()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := ln.Addr().String()
		metrics, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			ln.Close()
			t.Fatal(err)
		}
		metricsAddr := metrics.Addr().String()
		metricsBase = "http://" + metricsAddr
		metrics.Close()
		if err = ln.Close(); err != nil {
			t.Fatal(err)
		}
		base = "http://" + addr
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		t.Cleanup(cancel)
		cmd := exec.CommandContext(ctx, exe, "-test.run=^TestRuntimeWorker$")
		cmd.Env = append(os.Environ(), "TRAILGLASS_TEST_CHILD=yes", "TG_TEST_LISTEN="+addr, "TG_TEST_METRICS="+metricsAddr, "TG_TEST_ORIGIN="+origin.URL, "TG_TEST_STATE="+state, "TG_TEST_RULES="+dir)
		if err = cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if cmd.ProcessState == nil {
				cancel()
				cmd.Wait()
			}
		})
		for deadline := time.Now().Add(4 * time.Second); time.Now().Before(deadline); {
			if resp, err := client.Get(base + "/ready"); err == nil {
				resp.Body.Close()
				if resp.StatusCode == 204 {
					if probe("/healthz") != 200 || probe("/readyz") != 200 {
						t.Fatal("worker started with failing probes")
					}
					return cmd
				}
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatal("worker startup timed out")
		return nil
	}
	stop := func(cmd *exec.Cmd, sig os.Signal) {
		if err := cmd.Process.Signal(sig); err != nil {
			t.Fatal(err)
		}
		for deadline := time.Now().Add(time.Second); probe("/readyz") != 503; {
			if time.Now().After(deadline) {
				t.Fatal("readiness did not fail during drain")
			}
			time.Sleep(10 * time.Millisecond)
		}
		if probe("/healthz") != 200 || probe("/metrics") != 200 {
			t.Fatal("lost liveness or metrics during drain")
		}
		if err := cmd.Wait(); err != nil {
			t.Fatal(err)
		}
	}
	request := func(method, path, sid, key string) (int, []byte) {
		t.Helper()
		req, err := http.NewRequest(method, base+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.AddCookie(&http.Cookie{Name: "sid", Value: sid})
		if key != "" {
			req.Header.Set("X-API-Key", key)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, b
	}
	cmd := start()
	code, body := request("POST", "/api/v1/internal/tokens", "issuer", "")
	var token struct {
		Key string `json:"api_key"`
	}
	if code != 201 || json.Unmarshal(body, &token) != nil || !strings.HasPrefix(token.Key, "tg_hk_") {
		t.Fatal("missing synthetic credential")
	}
	if code, _ = request("GET", "/profile", "blocked", token.Key); code != 403 {
		t.Fatal("missing persisted block")
	}
	stop(cmd, syscall.SIGTERM)
	cmd = start()
	if code, _ = request("GET", "/profile", "blocked", ""); code != 403 {
		t.Fatal("lost restriction on restart")
	}
	if code, _ = request("GET", "/profile", "another", token.Key); code != 403 {
		t.Fatal("lost signing key on restart")
	}
	raw, err := embedded.Builtin.ReadFile("behaviors.json")
	if err != nil {
		t.Fatal(err)
	}
	write := func(b []byte) {
		if err := os.WriteFile(filepath.Join(dir, "behaviors.json"), b, 0600); err != nil {
			t.Fatal(err)
		}
		if err := cmd.Process.Signal(syscall.SIGHUP); err != nil {
			t.Fatal(err)
		}
	}
	if code, _ = request("GET", "/api/items?page=1", "reader", ""); code != 204 {
		t.Fatal("initial rules")
	}
	write(bytes.Replace(raw, []byte(`"challenge_pages": 15`), []byte(`"challenge_pages": 2`), 1))
	for deadline := time.Now().Add(3 * time.Second); ; {
		if code, _ = request("GET", "/api/items?page=2", "reader", ""); code == 429 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("SIGHUP did not update thresholds")
		}
		time.Sleep(10 * time.Millisecond)
	}
	write([]byte("{}"))
	for range 5 {
		time.Sleep(10 * time.Millisecond)
		if code, _ = request("GET", "/api/items?page=2", "reader", ""); code != 429 {
			t.Fatal("invalid rules replaced known good configuration")
		}
	}
	stop(cmd, os.Interrupt)
}

func TestCredentialHeaderFlags(t *testing.T) {
	path := filepath.Join(t.TempDir(), "runtime.json")
	if err := os.WriteFile(path, []byte(`{"credential_headers":["X-Company-Key"]}`), 0600); err != nil {
		t.Fatal(err)
	}
	for _, command := range []string{"shield", "authorize"} {
		for _, tc := range []struct {
			args []string
			want string
		}{
			{nil, ""},
			{[]string{"--credential-headers", "default"}, "Authorization,X-API-Key"},
			{[]string{"--runtime-config", path}, "X-Company-Key"},
			{[]string{"--runtime-config", path, "--credential-headers=X-Custom, Authorization"}, "X-Custom,Authorization"},
		} {
			r, _, err := runtimeFlags(command, tc.args)
			if err != nil {
				t.Fatal(err)
			}
			cfg, err := edgeConfig(r)
			if err != nil || strings.Join(cfg.CredentialHeaders, ",") != tc.want {
				t.Fatal(command, "incorrect credential headers", err)
			}
		}
		for _, bad := range []string{"", " ", ",X-Test", "X-Test, ", "A,,B", "bad name", "X-Key: fixture-value", "X-Key\r\nFoo", "X-Å"} {
			if _, _, err := runtimeFlags(command, []string{"--credential-headers", bad}); err == nil || strings.Contains(err.Error(), "fixture-value") {
				t.Fatal("invalid header accepted or reflected")
			}
		}
	}
	if err := os.WriteFile(path, []byte(`{"credential_headers":[""]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := runtimeFlags("shield", []string{"--runtime-config", path}); err == nil {
		t.Fatal("invalid JSON header accepted")
	}
}

func TestUpstreamAndShutdownFlags(t *testing.T) {
	path := filepath.Join(t.TempDir(), "runtime.json")
	const doc = `{"upstream":"https://example.test","upstream_ca_file":"root","upstream_tls_cert":"cert","upstream_tls_key":"key","preserve_host":true,"drain_delay_seconds":300,"shutdown_timeout_seconds":1}`
	if err := os.WriteFile(path, []byte(doc), 0600); err != nil {
		t.Fatal(err)
	}
	r, _, err := runtimeFlags("shield", []string{"--runtime-config", path})
	if err != nil || r.UpstreamCAFile != "root" || r.UpstreamTLSCert != "cert" || r.UpstreamTLSKey != "key" ||
		!r.PreserveHost || r.DrainDelaySeconds != 300 || r.ShutdownTimeoutSeconds != 1 {
		t.Fatal("upstream or shutdown settings not loaded", err)
	}
	r, _, err = runtimeFlags("shield", []string{"--runtime-config", path, "--upstream-ca-file=ca", "--upstream-tls-cert=client.crt",
		"--upstream-tls-key=client.key", "--preserve-host=false", "--drain-delay=0", "--shutdown-timeout=300"})
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := edgeConfig(r)
	if err != nil || cfg.UpstreamCAFile != "ca" || cfg.UpstreamTLSCert != "client.crt" || cfg.UpstreamTLSKey != "client.key" ||
		cfg.PreserveHost || r.DrainDelaySeconds != 0 || r.ShutdownTimeoutSeconds != 300 {
		t.Fatal("CLI overrides not applied", err)
	}
	for _, args := range [][]string{
		{"--drain-delay=-1"}, {"--drain-delay=301"}, {"--shutdown-timeout=0"}, {"--shutdown-timeout=301"},
		{"--upstream-ca-file=-"}, {"--upstream-tls-key=key"}, {"--upstream-tls-cert=cert"},
		{"--upstream=http://example.test", "--upstream-ca-file=ca"},
	} {
		if _, _, err := runtimeFlags("shield", args); !errors.Is(err, invalid) {
			t.Errorf("invalid flags accepted %q", args)
		}
	}
}
