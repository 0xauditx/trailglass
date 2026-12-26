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
