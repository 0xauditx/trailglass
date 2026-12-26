package config

import (
	"strings"
	"testing"
)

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
