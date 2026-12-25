package config

import (
	"bytes"
	"encoding/json"
	"math"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestLoad(t *testing.T) {
	c, err := Load(strings.NewReader(`{"max_active_actors":10,"d02":{"allowed_additional_sessions":2},"d03":{"routes":["decoy"]},"d04":{"indicators":[{"indicator_id":"ind","source_title":"Local","source_url":"https://example.org/advisory","published_at":"2025-01-01T00:00:00Z","expires_at":"2025-02-01T00:00:00Z","confidence":0.6,"license":"CC0"}]}}`))
	if err != nil || c.MaxActiveActors != 10 || c.D02.AllowedAdditionalSessions != 2 || c.D02.Lifetime.Std() != 15*time.Minute || len(c.D04.Indicators) != 1 {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "null", "[]", "{}{}", `{"unknown":1}`, `{"max_active_actors":null}`, `{"max_active_actors":1,"max_active_actors":2}`, `{"event_max_bytes":16385}`, `{"max_tenant_share":0}`, `{"actor_ttl":-1}`, `{"max_active_sessions":1000000000}`, `{"max_active_markers":0}`, `{"max_edges_per_session":0}`, `{"d01":{"distinct_groups":1}}`, `{"d02":{"max_retained_obs":0}}`, `{"d02":{"unknown":true}}`, `{"d03":{"routes":["a","a"]}}`, `{"d04":{"indicators":[{}]}}`, strings.Repeat(" ", 1<<20) + "{}"} {
		if _, err := Load(strings.NewReader(bad)); err == nil {
			t.Error("invalid config accepted")
		}
	}
	c.D04.Indicators[0].SourceURL += "?query=x"
	if c.Validate() == nil {
		t.Fatal("query accepted")
	}
	d := Default()
	d.MaxTenantShare = math.NaN()
	if d.Validate() == nil {
		t.Fatal("NaN share")
	}
}

func TestDurationAndAuditConfig(t *testing.T) {
	c := Default()
	if c.MaxAuditRecords != 8192 {
		t.Fatal(c.MaxAuditRecords)
	}
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"actor_ttl", "session_ttl", "plan_ttl", "window", "lifetime", "observation_window", "allowed_ingestion_lateness"} {
		if !strings.Contains(string(b), `"`+field+`":"`) {
			t.Fatal("not a duration string", field)
		}
	}
	got, err := Load(bytes.NewReader(b))
	if err != nil || !reflect.DeepEqual(c, got) {
		t.Fatal("round trip", got, err)
	}
	got, err = Load(strings.NewReader(`{"actor_ttl":"30m","session_ttl":"30m","plan_ttl":"15m","d01":{"window":"60s"},"d02":{"lifetime":"15m","observation_window":"60s","allowed_ingestion_lateness":"10s"},"max_audit_records":1}`))
	if err != nil || got.D01.Window.Std() != time.Minute || got.MaxAuditRecords != 1 {
		t.Fatal(got, err)
	}
	for _, raw := range []string{`""`, `" "`, `"0s"`, `"-1s"`, `"1"`, `"1.5ms"`, `"1us"`, `"25h"`, "null", "1000000000", "false"} {
		var d Duration
		if json.Unmarshal([]byte(raw), &d) == nil {
			t.Error("accepted duration", raw)
		}
		if _, err := Load(strings.NewReader(`{"d02":{"allowed_ingestion_lateness":` + raw + `}}`)); err == nil {
			t.Error("accepted config", raw)
		}
	}
	for _, n := range []int{0, 1, 1 << 20, 1<<20 + 1} {
		c.MaxAuditRecords = n
		if (c.Validate() == nil) != (n == 1 || n == 1<<20) {
			t.Error(n)
		}
	}
}
