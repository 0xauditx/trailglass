package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAuthorizeModesAndDoctor(t *testing.T) {
	dir := t.TempDir()
	token := filepath.Join(dir, "gateway.token")
	if err := os.WriteFile(token, []byte("fixture\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(dir, "runtime.json")
	for _, tc := range []struct {
		mode, token, addr, adapter, resolved, failed string
	}{
		{"", "", "", "envoy", "request-only", ""},
		{"request-only", "", "", "nginx", "request-only", ""},
		{"request-only", token, "0.0.0.0:8790", "traefik", "request-only", ""},
		{"observed", token, "", "envoy", "observed", ""},
		{"", token, "", "nginx", "", "gateway_observation"},
		{"observed", "", "", "envoy", "", "gateway_observation"},
		{"other", "", "", "envoy", "", "gateway_observation"},
		{"request-only", "", "0.0.0.0:8790", "traefik", "", "gateway_auth"},
		{"request-only", "", "", "other", "", "gateway_adapter"},
	} {
		data := fmt.Sprintf(`{"listen":%q,"observation_mode":%q,"token_file":%q,"adapter":%q,"upstream":"http://127.0.0.1:1"}`, tc.addr, tc.mode, tc.token, tc.adapter)
		if err := os.WriteFile(cfg, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		args := []string{"--runtime-config", cfg}
		r, _, err := runtimeFlags("authorize", args)
		if (err != nil) != (tc.failed != "") || err == nil && r.ObservationMode != tc.resolved {
			t.Fatal(tc.mode, err)
		}
		if tc.mode == "" && tc.token != "" {
			for _, hint := range []string{"--observation-mode request-only", "--observation-mode observed", "Nginx", "Traefik", "Envoy Lua", "Go middleware", "/v1/observe"} {
				if !strings.Contains(err.Error(), hint) {
					t.Fatal("migration guidance", err)
				}
			}
			if r, _, err := runtimeFlags("authorize", append(args, "--observation-mode", "observed")); err != nil || r.ObservationMode != "observed" {
				t.Fatal("CLI override", err)
			}
		}
		checks := map[string]doctorCheck{}
		for _, c := range preflightTarget(cfg, true, "authorize") {
			checks[c.Name] = c
			if c.Name == "upstream_and_decoy_collisions" || tc.failed == "" && c.Status == fail {
				t.Fatal(c)
			}
		}
		for _, key := range []string{"gateway_auth", "gateway_adapter", "gateway_observation", "gateway_affinity", "budget_posture"} {
			if checks[key].Status == "" {
				t.Fatal(key)
			}
		}
		if tc.failed != "" && checks[tc.failed].Status != fail || tc.resolved == "observed" && checks["gateway_affinity"].Status != warn {
			t.Fatal(checks)
		}
	}
	if err := doctorCommand([]string{"--target", "other", "--runtime-config", cfg}); err == nil {
		t.Fatal("invalid target")
	}
	if err := os.WriteFile(cfg, []byte(`{"observation_mode":"request-only"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := doctorCommand([]string{"--target", "authorize", "--runtime-config", cfg}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(token, []byte("bad token"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg, []byte(fmt.Sprintf(`{"token_file":%q,"observation_mode":"observed"}`, token)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := doctorCommand([]string{"--target", "authorize", "--runtime-config", cfg}); err == nil {
		t.Fatal("accepted malformed token")
	}
}
