package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/0xauditx/trailglass/internal/config"
	"github.com/0xauditx/trailglass/internal/rules"
)

// Use a single self-signed test identity for both ends of the loopback probe.
func TestInitEnterpriseFlagsAndDoctor(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(1), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	urlFile := write("url", []byte("rediss://"+ln.Addr().String()+"\n"))
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	caFile := write("ca.crt", cert)
	certFile := write("tls.crt", cert)
	keyFile := write("tls.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk}))
	out := filepath.Join(dir, "deployment")
	if err := run([]string{"init", "--out", out, "--upstream=https://example.test",
		"--store-url-file", urlFile, "--store-ca-file", caFile, "--store-pool-size=128",
		"--store-tls-cert", certFile, "--store-tls-key", keyFile, "--metrics-listen=:9090",
		"--credential-headers=X-Custom, Authorization", "--audit-log=-",
		"--graphql-paths=/query, /gql", "--mcp-paths=/tools,/rpc",
	}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(out, "runtime.json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	r, err := config.LoadRuntime(bytes.NewReader(data))
	if err != nil || r.StoreURL != "" || r.StoreURLFile != urlFile || r.StoreCAFile != caFile ||
		r.StoreTLSCert != certFile || r.StoreTLSKey != keyFile || r.StorePoolSize != 128 ||
		r.MetricsListen != ":9090" || r.AuditLog != "-" || bytes.Contains(data, []byte("rediss://")) ||
		bytes.Contains(data, []byte("-----BEGIN")) || !slices.Equal(r.CredentialHeaders, []string{"X-Custom", "Authorization"}) ||
		!slices.Equal(r.GraphQLPaths, []string{"/query", "/gql"}) || !slices.Equal(r.MCPPaths, []string{"/tools", "/rpc"}) {
		t.Fatal("enterprise configuration did not round-trip safely", err)
	}
	if _, _, err := runtimeFlags("shield", []string{"--runtime-config", path}); err != nil {
		t.Fatal(err)
	}

	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(cert) {
		t.Fatal("invalid test CA")
	}
	deadline := time.Now().Add(5 * time.Second)
	if err := ln.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err == nil {
			defer conn.Close()
			server := tls.Server(conn, &tls.Config{
				Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
				ClientAuth:   tls.RequireAndVerifyClientCert, ClientCAs: roots, MinVersion: tls.VersionTLS12,
			})
			const ping = "*1\r\n$4\r\nPING\r\n"
			buf := make([]byte, len(ping))
			if err = conn.SetDeadline(deadline); err == nil {
				_, err = io.ReadFull(server, buf)
			}
			if err == nil && string(buf) != ping {
				err = errors.New("expected Redis PING")
			}
			if err == nil {
				_, err = io.WriteString(server, "+PONG\r\n")
			}
		}
		done <- err
	}()
	err = run([]string{"doctor", "--runtime-config", path, "--probe-upstream=false"})
	ln.Close()
	if serverErr := <-done; err != nil || serverErr != nil {
		t.Fatal("doctor mTLS preflight", err, serverErr)
	}
}

func TestInitCredentialDefaults(t *testing.T) {
	dir := t.TempDir()
	if err := run([]string{"init", "--out", dir, "--upstream=https://example.test",
		"--credential-headers=default", "--store-url=rediss://example.test:6379", "--store-ca-file=ca.crt",
	}); err != nil {
		t.Fatal(err)
	}
	r, _, err := runtimeFlags("shield", []string{"--runtime-config", filepath.Join(dir, "runtime.json")})
	if err != nil || !slices.Equal(r.CredentialHeaders, []string{"Authorization", "X-API-Key"}) ||
		r.StorePoolSize != 0 || r.StoreCAFile != "ca.crt" || r.StoreURL != "rediss://example.test:6379" {
		t.Fatal("unexpected init defaults", err)
	}
}

func TestInitRejectsInvalidEnterpriseFlags(t *testing.T) {
	for _, extra := range [][]string{
		{"--store-url=redis://localhost:6379", "--store-url-file=url"},
		{"--store-url-file=-"}, {"--store-ca-file=-"},
		{"--store-pool-size=-1"}, {"--store-pool-size=129"}, {"--store-pool-size=1.5"},
		{"--store-tls-cert=cert"}, {"--store-tls-key=key"},
		{"--store-tls-cert=-", "--store-tls-key=key"}, {"--store-tls-cert=cert", "--store-tls-key=-"},
		{"--store-url=redis://localhost:6379", "--store-ca-file=ca"},
		{"--store-url=redis://localhost:6379", "--store-tls-cert=cert", "--store-tls-key=key"},
		{"--credential-headers="}, {"--credential-headers=Cookie"}, {"--credential-headers=X-Trailglass-Test"},
		{"--credential-headers=X-Key, "}, {"--credential-headers=X-Key: fixture-value"}, {"--credential-headers=X-Key\r\n"},
		{"--metrics-listen=bad"}, {"--metrics-listen=:65536"}, {"--metrics-listen=127.0.0.1:8787"},
	} {
		out := filepath.Join(t.TempDir(), "deployment")
		err := run(append([]string{"init", "--out", out, "--upstream=https://example.test"}, extra...))
		if !errors.Is(err, invalid) || strings.Contains(err.Error(), "fixture-value") {
			t.Errorf("expected safe rejection for %q", extra)
		}
		if _, err := os.Stat(out); !os.IsNotExist(err) {
			t.Fatal("invalid configuration left partial output")
		}
	}
}

func TestHelmEnterpriseRuntime(t *testing.T) {
	helm, err := exec.LookPath("helm")
	if errors.Is(err, exec.ErrNotFound) {
		t.Skip("helm not installed")
	}
	if err != nil {
		t.Fatal(err)
	}
	const chart = "../../charts/trailglass"
	invoke := func(wantErr string, args ...string) string {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, helm, args...)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		output, err := cmd.Output()
		if wantErr == "" && err != nil || wantErr != "" && (err == nil || !strings.Contains(stderr.String(), wantErr)) {
			t.Fatalf("helm %v: %v, stderr: %s", args, err, stderr.String())
		}
		return string(output)
	}
	render := func(args ...string) (string, config.RuntimeConfig) {
		t.Helper()
		manifest := invoke("", append([]string{"template", "test", chart}, args...)...)
		_, block, ok := strings.Cut(manifest, "  runtime.json: |\n")
		if !ok {
			t.Fatal("missing runtime.json in rendered ConfigMap")
		}
		// A custom pack is a sibling of the indented runtime block.
		block, _, _ = strings.Cut(block, "\n---")
		block, _, _ = strings.Cut(block, "\n  \"")
		r, err := config.LoadRuntime(strings.NewReader(block))
		if err != nil || !validRuntime(r) {
			t.Fatal("invalid rendered runtime.json", err)
		}
		return manifest, r
	}
	chartYAML, err := os.ReadFile(filepath.Join(chart, "Chart.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var appVersion string
	for _, line := range strings.Split(string(chartYAML), "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "appVersion:"); ok {
			appVersion = strings.Trim(strings.TrimSpace(v), `"`)
		}
	}
	if appVersion == "" {
		t.Fatal("missing appVersion in Chart.yaml")
	}
	invoke("", "lint", chart)
	defaults, r := render()
	if r.BudgetHistoryDir != "" || strings.Contains(defaults, "budget_history_") || strings.Contains(defaults, "initContainers:") {
		t.Fatal("history must be opt-in")
	}
	if r.StorePoolSize != 0 || r.AuditLog != "" || len(r.CredentialHeaders)+len(r.GraphQLPaths)+len(r.MCPPaths) != 0 ||
		strings.Contains(defaults, "/var/run/trailglass/store") || !strings.Contains(defaults, "ghcr.io/0xauditx/trailglass:"+appVersion) {
		t.Fatal("unsafe chart defaults or unexpected image version")
	}
	if r.PreserveHost || r.DrainDelaySeconds != 5 || r.ShutdownTimeoutSeconds != 25 ||
		strings.Contains(defaults, "/var/run/trailglass/upstream-") || !strings.Contains(defaults, "terminationGracePeriodSeconds: 35") ||
		!strings.Contains(defaults, "readinessProbe:\n            httpGet:\n              path: /readyz") ||
		!strings.Contains(defaults, "livenessProbe:\n            httpGet:\n              path: /healthz") {
		t.Fatal("unexpected upstream or probe defaults")
	}
	// Remove new defaults to simulate upgrading a v5.0 release with --reuse-values.
	legacy, r := render("--set", "redis.existingSecret=legacy,redis.secretKey=url,metrics.enabled=false",
		"--set", "store.poolSize=null,store.caSecretKey=null,store.tlsCertKey=null,store.tlsKeyKey=null",
		"--set", "credentialHeaders=null,graphqlPaths=null,mcpPaths=null,auditLog=null,budgetHistory=null",
		"--set", "upstreamTLS=null,preserveHost=null,terminationGracePeriodSeconds=null,drainDelaySeconds=null,shutdownTimeoutSeconds=null")
	if r.PreserveHost || r.DrainDelaySeconds != 5 || r.ShutdownTimeoutSeconds != 25 ||
		!strings.Contains(legacy, "terminationGracePeriodSeconds: 35") || strings.Contains(legacy, "--upstream-") ||
		strings.Count(legacy, "tcpSocket:") != 2 {
		t.Fatal("missing --reuse-values defaults")
	}
	reused, _ := render("--set", "upstream=https://example.test,upstreamTLS.caExistingSecret=ca,upstreamTLS.tlsExistingSecret=client",
		"--set", "upstreamTLS.caSecretKey=null,upstreamTLS.tlsCertKey=null,upstreamTLS.tlsKeyKey=null")
	for _, arg := range []string{"--upstream-ca-file=/var/run/trailglass/upstream-ca/ca.crt",
		"--upstream-tls-cert=/var/run/trailglass/upstream-tls/tls.crt", "--upstream-tls-key=/var/run/trailglass/upstream-tls/tls.key"} {
		if !strings.Contains(reused, arg) {
			t.Errorf("missing --reuse-values argument %s", arg)
		}
	}
	if r.StorePoolSize != 0 || !strings.Contains(legacy, "--store-url-file=/var/run/trailglass/store/url") ||
		strings.Contains(legacy, "--metrics-listen") || strings.Contains(legacy, "--store-tls-") || strings.Contains(legacy, "--store-ca-") {
		t.Fatal("legacy Redis Secret or disabled metrics changed")
	}
	const historyDir = "/var/lib/trailglass/history"
	history, r := render("--set", "budgetHistory.enabled=true,budgetHistory.maxBytes=67108864")
	if r.BudgetHistoryDir != historyDir || r.BudgetHistoryMaxBytes != config.HistorySegmentBytes ||
		!strings.Contains(history, "mkdir -p "+historyDir+"\n              chmod 0700 "+historyDir) ||
		!strings.Contains(history, "initContainers:") || strings.Count(history, "mountPath: /var/lib/trailglass") != 2 {
		t.Fatal("history alone must stage a private directory on the shared state volume")
	}
	invoke("budgetHistory.enabled", "template", "test", chart, "--set-string", "budgetHistory.enabled=false")
	for _, size := range []string{"67108863", "1099511627777", "1.5", "invalid"} {
		invoke("budgetHistory.maxBytes", "template", "test", chart, "--set", "budgetHistory.enabled=true,budgetHistory.maxBytes="+size)
	}

	const example = "../../examples/helm/values-api.yaml"
	invoke("", "lint", chart, "-f", example)
	api, r := render("-f", example)
	if r.Mode != "shadow" || r.SessionCookie != "" || r.StoreURL != "" ||
		!slices.Equal(r.CredentialHeaders, []string{"Authorization", "X-API-Key"}) ||
		!slices.Equal(r.RouteTemplates, []string{"/api/customers", "/api/orders"}) ||
		r.BudgetHistoryDir != historyDir || r.BudgetHistoryMaxBytes != config.DefaultHistoryBytes ||
		r.RulesDir != "/var/lib/trailglass/rules" || !strings.Contains(api, "chmod 0700 "+historyDir) ||
		!strings.Contains(api, "--store-url-file=/var/run/trailglass/store/store_url") ||
		!strings.Contains(api, `secretName: "trailglass-store"`) || !strings.Contains(api, `secretName: "trailglass-keys"`) {
		t.Fatal("unexpected API rollout configuration")
	}
	_, quoted, ok := strings.Cut(api, `  "behaviors.json": `)
	line, _, _ := strings.Cut(quoted, "\n")
	data, err := strconv.Unquote(line)
	if !ok || err != nil {
		t.Fatal("missing or invalid API rule pack", err)
	}
	packs, err := effectivePacks("")
	if err != nil {
		t.Fatal(err)
	}
	packs["behaviors.json"].Data = []byte(data)
	pack, err := rules.Compile(packs)
	if err != nil {
		t.Fatal(err)
	}
	if b := pack.DetectorRules().ExfilBudget; b.BlockScope != "route" || b.APIWarning != "observe" || b.BlockRecords != 500 {
		t.Fatal("unexpected API export policy")
	}

	caOnly, r := render("--set", "redis.url=rediss://localhost:6379,store.caExistingSecret=ca")
	if r.StoreURL != "rediss://localhost:6379" || !strings.Contains(caOnly, "--store-ca-file=/var/run/trailglass/store-ca/ca.crt") ||
		strings.Contains(caOnly, "--store-tls-") || strings.Contains(caOnly, "--store-url-file") {
		t.Fatal("unexpected Redis CA-only configuration")
	}
	clientOnly, _ := render("--set", "store.existingSecret=url,store.tlsExistingSecret=client")
	if !strings.Contains(clientOnly, "--store-tls-cert=/var/run/trailglass/store-tls/tls.crt") ||
		!strings.Contains(clientOnly, "--store-tls-key=/var/run/trailglass/store-tls/tls.key") || strings.Contains(clientOnly, "--store-ca-") {
		t.Fatal("unexpected Redis client identity configuration")
	}

	manifest, r := render("--set", "store.existingSecret=url-secret,store.poolSize=128,auditLog=-",
		"--set", "upstream=https://example.test,preserveHost=true,drainDelaySeconds=0,shutdownTimeoutSeconds=30,terminationGracePeriodSeconds=40",
		"--set", "upstreamTLS.caExistingSecret=origin-ca,upstreamTLS.caSecretKey=trust.pem",
		"--set", "upstreamTLS.tlsExistingSecret=origin-client,upstreamTLS.tlsCertKey=id.crt,upstreamTLS.tlsKeyKey=id.key",
		"--set", "store.caExistingSecret=ca-secret,store.caSecretKey=root.pem",
		"--set", "store.tlsExistingSecret=client-secret,store.tlsCertKey=client.crt,store.tlsKeyKey=client.key",
		"--set", "credentialHeaders={Authorization,X-API-Key}", "--set", "graphqlPaths={/query,/gql}", "--set", "mcpPaths={/tools,/rpc}")
	if !r.PreserveHost || r.DrainDelaySeconds != 0 || r.ShutdownTimeoutSeconds != 30 ||
		!strings.Contains(manifest, "terminationGracePeriodSeconds: 40") {
		t.Fatal("unexpected custom lifecycle or Host settings")
	}
	if r.StorePoolSize != 128 || r.AuditLog != "-" || r.StoreURL != "" ||
		!slices.Equal(r.CredentialHeaders, []string{"Authorization", "X-API-Key"}) ||
		!slices.Equal(r.GraphQLPaths, []string{"/query", "/gql"}) || !slices.Equal(r.MCPPaths, []string{"/tools", "/rpc"}) {
		t.Fatal("enterprise values lost in rendered runtime.json")
	}
	_, args, ok := strings.Cut(manifest, "          args:\n")
	args, _, _ = strings.Cut(args, "\n          ports:")
	if !ok || strings.Contains(manifest, "env:") || strings.Contains(manifest, "envFrom:") ||
		args != `            - shield
            - --runtime-config
            - /etc/trailglass/runtime.json
            - --store-url-file=/var/run/trailglass/store/store_url
            - --store-ca-file=/var/run/trailglass/store-ca/root.pem
            - --store-tls-cert=/var/run/trailglass/store-tls/client.crt
            - --store-tls-key=/var/run/trailglass/store-tls/client.key
            - --upstream-ca-file=/var/run/trailglass/upstream-ca/trust.pem
            - --upstream-tls-cert=/var/run/trailglass/upstream-tls/id.crt
            - --upstream-tls-key=/var/run/trailglass/upstream-tls/id.key
            - --metrics-listen=:9090` {
		t.Fatal("unexpected container environment or arguments")
	}
	for _, vol := range []struct {
		name, secret string
		keys         []string
	}{
		{"store", "url-secret", []string{"store_url"}},
		{"store-ca", "ca-secret", []string{"root.pem"}},
		{"store-tls", "client-secret", []string{"client.crt", "client.key"}},
		{"upstream-ca", "origin-ca", []string{"trust.pem"}},
		{"upstream-tls", "origin-client", []string{"id.crt", "id.key"}},
	} {
		mount := "- name: " + vol.name + "\n              mountPath: /var/run/trailglass/" + vol.name + "\n              readOnly: true"
		volume := "- name: " + vol.name + "\n          secret:\n            secretName: \"" + vol.secret + "\"\n            defaultMode: 0400\n            items:"
		for _, key := range vol.keys {
			volume += "\n              - key: \"" + key + "\"\n                path: \"" + key + "\""
		}
		if !strings.Contains(manifest, mount) || !strings.Contains(manifest, volume) {
			t.Errorf("incorrect Secret projection for %s", vol.name)
		}
	}
	for _, size := range []string{"-1", "129", "8.5", "bad"} {
		invoke("store.poolSize", "template", "test", chart, "--set", "store.poolSize="+size)
	}
	for _, key := range []string{"caSecretKey", "tlsCertKey", "tlsKeyKey"} {
		for _, value := range []string{".", "..data", ".hidden", "a/b", "bad key", ""} {
			invoke("store."+key, "template", "test", chart, "--set-string", "store."+key+"="+value)
		}
	}
	for _, bad := range []string{"drainDelaySeconds=-1", "drainDelaySeconds=301", "shutdownTimeoutSeconds=0", "shutdownTimeoutSeconds=301",
		"terminationGracePeriodSeconds=-1", "preserveHost=invalid", "upstreamTLS.caSecretKey=..data", "upstreamTLS.tlsCertKey=a/b", "upstreamTLS.tlsKeyKey=.hidden"} {
		key, _, _ := strings.Cut(bad, "=")
		invoke(key, "template", "test", chart, "--set", bad)
	}
	invoke("https://", "template", "test", chart, "--set", "upstreamTLS.caExistingSecret=ca")
	invoke("rediss://", "template", "test", chart, "--set", "redis.url=redis://localhost:6379,store.caExistingSecret=ca")
	invoke("authenticated Redis", "template", "test", chart, "--set", "redis.url=redis://user@localhost:6379")
}
