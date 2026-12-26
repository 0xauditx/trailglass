package config

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestRuntimeStoreFileAndMetrics(t *testing.T) {
	c, err := LoadRuntime(strings.NewReader(`{"store_url_file":"/store/url","metrics_listen":":9090"}`))
	if err != nil || c.StoreURLFile != "/store/url" || c.StoreURL != "" || c.MetricsListen != ":9090" {
		t.Fatal("invalid store file or metrics settings", err)
	}
	data, err := json.Marshal(DefaultRuntime())
	if err != nil || strings.Contains(string(data), "store_url_file") || strings.Contains(string(data), "metrics_listen") {
		t.Fatal("unset optional settings must be omitted", err)
	}
	for _, doc := range []string{
		`{"store_url_file":"-"}`, `{"store_url":"redis://localhost:6379","store_url_file":"url"}`,
		`{"store_url_file":1}`, `{"metrics_listen":true}`,
	} {
		if _, err := LoadRuntime(strings.NewReader(doc)); err != ErrInvalid {
			t.Fatal("invalid runtime settings accepted")
		}
	}
}

func TestRuntimeRedisOptions(t *testing.T) {
	c, err := LoadRuntime(strings.NewReader(`{"store_url":"rediss://localhost:6379","store_pool_size":128,"store_ca_file":"ca","store_tls_cert":"cert","store_tls_key":"key"}`))
	if err != nil || c.StorePoolSize != 128 || c.StoreCAFile != "ca" || c.StoreTLSCert != "cert" || c.StoreTLSKey != "key" {
		t.Fatal("Redis settings not loaded", err)
	}
	data, err := json.Marshal(DefaultRuntime())
	if err != nil || strings.Contains(string(data), "store_pool_size") || strings.Contains(string(data), "store_ca_file") || strings.Contains(string(data), "store_tls_") {
		t.Fatal("optional Redis fields must be omitted by default", err)
	}
	for _, doc := range []string{
		`{"store_pool_size":-1}`, `{"store_pool_size":129}`, `{"store_pool_size":"8"}`,
		`{"store_ca_file":"-"}`, `{"store_tls_cert":"cert"}`, `{"store_tls_key":"key"}`,
		`{"store_tls_cert":"-","store_tls_key":"key"}`, `{"store_tls_cert":"cert","store_tls_key":"-"}`,
		`{"store_url":"redis://localhost:6379","store_ca_file":"ca"}`,
	} {
		if _, err := LoadRuntime(strings.NewReader(doc)); err != ErrInvalid {
			t.Fatal("invalid Redis configuration accepted", doc)
		}
	}
}

func TestLoadRuntime(t *testing.T) {
	c, err := LoadRuntime(strings.NewReader(`{"tenant":"test","fail_open":false,"decoy_paths":["/trap"],"network_remediation":true}`))
	if err != nil || c.FailOpen || c.Tenant != "test" || c.Mode != "shadow" || !c.NetworkRemediation || len(c.DecoyPaths) != 1 {
		t.Fatal(c, err)
	}
	for _, doc := range []string{`null`, `{"mode":"shadow","mode":"enforce"}`, `{"Mode":"shadow"}`, `{"trusted_proxies":[null]}`, `{"fail_open":null}`, `{"unused":0}`, `{}{}`, `{"decoy_paths":"/"}`, strings.Repeat(" ", 1<<20) + "{}"} {
		if _, err := LoadRuntime(strings.NewReader(doc)); err != ErrInvalid {
			t.Fatalf("invalid document of length %d accepted", len(doc))
		}
	}
}

func TestRuntimeUpstreamAndShutdown(t *testing.T) {
	c, err := LoadRuntime(strings.NewReader(`{}`))
	if err != nil || c.PreserveHost || c.DrainDelaySeconds != 0 || c.ShutdownTimeoutSeconds != 5 {
		t.Fatal("unexpected runtime defaults", err)
	}
	for _, doc := range []string{
		`{"upstream_tls_cert":"client"}`, `{"upstream_tls_key":"key"}`, `{"upstream_ca_file":"-"}`,
		`{"upstream":"http://example.test","upstream_ca_file":"ca"}`,
		`{"drain_delay_seconds":-1}`, `{"drain_delay_seconds":301}`, `{"shutdown_timeout_seconds":0}`, `{"shutdown_timeout_seconds":301}`,
	} {
		if _, err := LoadRuntime(strings.NewReader(doc)); err != ErrInvalid {
			t.Errorf("accepted invalid runtime %s", doc)
		}
	}
}
