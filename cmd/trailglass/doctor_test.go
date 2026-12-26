package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/0xauditx/trailglass/internal/config"
	"github.com/0xauditx/trailglass/internal/rules"
	embedded "github.com/0xauditx/trailglass/rules"
)

func TestDoctorPreflightChecks(t *testing.T) {
	path := filepath.Join(t.TempDir(), "runtime.json")
	if err := os.WriteFile(path, []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"audit_log":          "decision audit log not configured",
		"metrics_listener":   "dedicated metrics listener not configured",
		"store_tls_pair":     "store TLS files not configured",
		"upstream_tls_pair":  "upstream TLS files not configured",
		"exemptions_posture": "no declarative exemptions configured",
	}
	for _, c := range preflight(path, false) {
		if msg, ok := want[c.Name]; ok {
			if c.Status != pass || c.Message != msg {
				t.Error(c)
			}
			delete(want, c.Name)
		}
	}
	if len(want) != 0 {
		t.Fatal("missing checks", want)
	}
}

func TestDoctorAuditLog(t *testing.T) {
	if got := checkAuditLog("-"); got != (doctorCheck{"audit_log", pass, "streaming decision audit log to stdout"}) {
		t.Fatal(got)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	if got := checkAuditLog(path); got.Status != pass {
		t.Fatal(got)
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 0 {
		t.Fatal("probe left files behind", err)
	}
	if err := os.WriteFile(path, []byte("untouched"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := checkAuditLog(path); got.Status != pass {
		t.Fatal(got)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{link, dir, filepath.Join(dir, "missing", "log")} {
		if got := checkAuditLog(bad); got.Status != fail {
			t.Error(got)
		}
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if got := checkAuditLog(path); got.Status != fail {
		t.Fatal(got)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "untouched" {
		t.Fatal("probe modified log", err)
	}
	if err := os.Chmod(dir, 0500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chmod(dir, 0700); err != nil {
			t.Error(err)
		}
	})
	if got := checkAuditLog(filepath.Join(dir, "new")); got.Status != fail {
		t.Fatal(got)
	}
}

func TestDoctorMetricsListener(t *testing.T) {
	r := config.RuntimeConfig{Listen: ":8080", ConsoleListen: "127.0.0.1:8081"}
	for _, tc := range []struct{ addr, status string }{
		{":9090", pass}, {"[::1]:9090", pass}, {"localhost:9090", pass},
		{"localhost", fail}, {"127.0.0.1:", fail}, {"bad host:9090", fail},
		{":http", fail}, {":0", fail}, {":65536", fail}, {r.Listen, fail}, {r.ConsoleListen, fail},
	} {
		r.MetricsListen = tc.addr
		if got := checkMetricsListener(r); got.Status != tc.status {
			t.Errorf("%q: %+v", tc.addr, got)
		}
	}
}

func TestDoctorClientTLS(t *testing.T) {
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
	privateKey := func(name string, k ed25519.PrivateKey) string {
		t.Helper()
		der, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			t.Fatal(err)
		}
		return write(name, "PRIVATE KEY", der)
	}
	keyFile := privateKey("key", key)
	_, other, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	cert := func(name string, from, until int) string {
		t.Helper()
		leaf := &x509.Certificate{SerialNumber: big.NewInt(1),
			NotBefore: now.AddDate(0, 0, from), NotAfter: now.AddDate(0, 0, until)}
		der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, pub, key)
		if err != nil {
			t.Fatal(err)
		}
		return write(name, "CERTIFICATE", der)
	}
	valid := cert("valid", -1, 30)
	soon := cert("soon", -1, 7)
	badCA := write("invalid", "CERTIFICATE", []byte("invalid"))
	for _, tc := range []struct{ cert, key, ca, status, message string }{
		{valid, keyFile, "", pass, "matching"},
		{valid, keyFile, valid, pass, "matching"},
		{soon, keyFile, valid, warn, "under 14 days"},
		{cert("past", -2, -1), keyFile, "", fail, "expired"},
		{cert("future", 1, 30), keyFile, "", fail, "not yet valid"},
		{valid, privateKey("other", other), "", fail, "cannot load"},
		{"", keyFile, "", fail, "cannot load"},
		{valid, "", "", fail, "cannot load"},
		{"", "", valid, pass, "valid store CA"},
		{"", "", filepath.Join(dir, "missing"), fail, "cannot read"},
		{"", "", badCA, fail, "PEM"},
		{soon, keyFile, badCA, fail, "PEM"},
	} {
		for target, got := range map[string]doctorCheck{
			"store":    checkStoreTLS(config.RuntimeConfig{StoreTLSCert: tc.cert, StoreTLSKey: tc.key, StoreCAFile: tc.ca}),
			"upstream": checkUpstreamTLS(config.RuntimeConfig{UpstreamTLSCert: tc.cert, UpstreamTLSKey: tc.key, UpstreamCAFile: tc.ca}),
		} {
			want := strings.ReplaceAll(tc.message, "store", target)
			if got.Name != target+"_tls_pair" || got.Status != tc.status || !strings.Contains(got.Message, want) {
				t.Errorf("want %s %q, got %+v", tc.status, want, got)
			}
		}
	}

	t.Run("upstream mTLS probe", func(t *testing.T) {
		pair, err := tls.LoadX509KeyPair(valid, keyFile)
		if err != nil {
			t.Fatal(err)
		}
		roots := x509.NewCertPool()
		roots.AddCert(pair.Leaf)
		origin := httptest.NewUnstartedServer(http.NotFoundHandler())
		origin.TLS = &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots}
		origin.StartTLS()
		defer origin.Close()
		r := config.DefaultRuntime()
		r.Upstream = origin.URL
		r.UpstreamCAFile = write("origin-ca", "CERTIFICATE", origin.Certificate().Raw)
		r.UpstreamTLSCert, r.UpstreamTLSKey = valid, keyFile
		data, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "runtime.json")
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		for _, check := range preflight(path, true) {
			if check.Status == fail {
				t.Fatal(check)
			}
			if check.Name == "upstream_and_decoy_collisions" && check.Status == pass {
				return
			}
		}
		t.Fatal("missing upstream probe")
	})
}

func TestDoctorExemptions(t *testing.T) {
	if got := checkExemptions(nil); got.Status != fail {
		t.Fatal(got)
	}
	data, err := embedded.Builtin.ReadFile("behaviors.json")
	if err != nil {
		t.Fatal(err)
	}
	var pack map[string]json.RawMessage
	if err = json.Unmarshal(data, &pack); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for _, tc := range []struct {
		days            []int
		status, message string
	}{
		{[]int{0, 8}, pass, "2 active"},
		{[]int{-1, -2, 30}, warn, "2 expired"},
		{[]int{1, 6, 30}, warn, "2 expiring soon"},
		{[]int{-1, 2}, warn, "1 expired, 1 expiring soon"},
	} {
		var entries []rules.Exemption
		for i, days := range tc.days {
			x := rules.Exemption{ID: fmt.Sprintf("job-%d", i), Reason: "test", Paths: []string{"/export"}, Detectors: []string{"D10"}}
			if days != 0 {
				x.ExpiresAt = time.Now().Add(time.Duration(days) * 24 * time.Hour).Format(time.RFC3339)
			}
			entries = append(entries, x)
		}
		pack["exemptions"], err = json.Marshal(entries)
		if err != nil {
			t.Fatal(err)
		}
		body, err := json.Marshal(pack)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "behaviors.json"), body, 0600); err != nil {
			t.Fatal(err)
		}
		snapshot, err := rules.Load(dir)
		if err != nil {
			t.Fatal(err)
		}
		if got := checkExemptions(snapshot); got.Status != tc.status || !strings.Contains(got.Message, tc.message) {
			t.Errorf("days %v: %+v", tc.days, got)
		}
	}
}
