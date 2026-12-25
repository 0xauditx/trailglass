package event

import (
	"encoding/json"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

const sample = `{"schema_version":"1.0","event_id":"e","tenant_ref":"t","event_time":"2026-01-01T00:00:00.123456789Z","observed_at":"2026-01-01T00:00:00Z","sequence":0,"source":"local","kind":"http_access","trust_level":"trusted","actor_ref":"a","session_ref":"s","method":"GET","status":200,"route_group":"metadata"}`

func TestParseEvent(t *testing.T) {
	v, err := ParseEvent([]byte(sample))
	if err != nil || v.EventTime.Nanosecond() != 123000000 {
		t.Fatal("millisecond normalization", err)
	}
	for _, bad := range []string{"", "{}", "null", sample + "{}", sample + strings.Repeat(" ", MaxBytes), sample[:len(sample)-1],
		strings.Replace(sample, "200", "99", 1), strings.Replace(sample, "200", "600", 1), strings.Replace(sample, "200", "0", 1),
		strings.Replace(sample, "Z", "+00:00", 1), strings.Replace(sample, "Z", "-05:00", 1),
		strings.Replace(sample, `"sequence":0,`, "", 1), strings.Replace(sample, `"s"`, "null", 1), strings.Replace(sample, "session_ref", "Session_Ref", 1),
		strings.Replace(sample, `"GET"`, `"OTHER"`, 1), strings.Replace(sample, "1.0", "2.0", 1),
		strings.Replace(sample, "http_access", "other", 1), strings.Replace(sample, "trusted", "unknown", 1)} {
		if _, err := ParseEvent([]byte(bad)); err == nil {
			t.Error("invalid event accepted")
		}
	}
	for _, extra := range []string{`"body":"x"`, `"authorization":"x"`, `"query":"x"`, `"cookie":"x"`, `"session_ref":"y"`, `"network_ref":""`, `"policy_ref":null`} {
		if _, err := ParseEvent([]byte("{" + extra + "," + sample[1:])); err == nil {
			t.Error("accepted extra field", extra)
		}
	}
	exact := sample + strings.Repeat(" ", MaxBytes-len(sample))
	if _, err := ParseEvent([]byte(exact)); err != nil {
		t.Fatal("boundary")
	}
	for _, k := range []string{Issued, Observed, Violation, Intel} {
		v.Kind = k
		if _, err := v.Normalize(); err == nil {
			t.Error("missing conditional", k)
		}
	}
	v.Kind = Issued
	v.MarkerRef = "ref"
	past := v.EventTime.Add(-time.Second)
	v.MarkerExpiresAt = &past
	if _, err := v.Normalize(); err == nil {
		t.Error("expired on issue")
	}
}

func TestRefPrivacy(t *testing.T) {
	for _, s := range []string{"", "Authorization", "Bearer value", "cookie_value", "Cookie: value", "basic_dummy", "api-key", "password", "sk_test", "github_pat_dummy", "user@example.invalid", "192.0.2.1", "/api?a=1", "x=y", "a\nb", "tg1.k.1.r.m", strings.Repeat("x", 97)} {
		if ValidRef(s) {
			t.Error("accepted sensitive reference")
		}
		b, _ := json.Marshal(s)
		if _, err := ParseEvent([]byte(strings.Replace(sample, `"s"`, string(b), 1))); err == nil || err.Error() != ErrInvalid.Error() {
			t.Fatal("unsafe error")
		}
	}
}

func FuzzParseEvent(f *testing.F) {
	for _, s := range []string{sample, "null", "{", sample + "{}", strings.Repeat("x", MaxBytes+1)} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		v, err := ParseEvent(data)
		if err != nil {
			return
		}
		if len(data) > MaxBytes {
			t.Fatal("oversize")
		}
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		again, err := ParseEvent(b)
		if err != nil {
			t.Fatal(err)
		}
		b2, err := json.Marshal(again)
		if err != nil || string(b2) != string(b) {
			t.Fatal("noncanonical round trip")
		}
	})
}

func TestOptionalIdentity(t *testing.T) {
	v, err := ParseEvent([]byte(sample))
	if err != nil {
		t.Fatal(err)
	}
	v.ActorRef, v.SessionRef, v.NetworkRef = "", "", "perimeter"
	v.TrustLevel = "observed"
	v.MarkerRef, v.PolicyRef, v.IndicatorRef = "marker", "policy", "intel"
	for _, kind := range []string{"http_access", "marker_observed", "tripwire_observed", "policy_violation", "intel_match"} {
		v.Kind = kind
		b, err := json.Marshal(v)
		if err != nil || strings.Contains(string(b), "session_ref") || strings.Contains(string(b), "actor_ref") {
			t.Fatal("identity fields", err)
		}
		got, err := ParseEvent(b)
		if err != nil || got.Trusted() {
			t.Fatal(kind, err)
		}
	}
	v.Kind = "http_request"
	if _, err := v.Normalize(); err == nil {
		t.Fatal("obsolete HTTP kind")
	}
	v.Kind = "marker_issued"
	exp := v.EventTime.Add(time.Minute)
	v.MarkerExpiresAt = &exp
	if _, err := v.Normalize(); err == nil {
		t.Fatal("missing issuer session")
	}
	v.SessionRef = "issuer"
	if _, err := v.Normalize(); err != nil {
		t.Fatal(err)
	}
}

func TestEventSchemaContract(t *testing.T) {
	b, err := os.ReadFile("../../schemas/event.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var schema struct {
		Required   []string
		Properties map[string]struct{ Enum []string }
		Defs       map[string]struct {
			Pattern string
			Not     struct{ Pattern string }
		} `json:"$defs"`
		AllOf []struct {
			If struct {
				Properties map[string]struct{ Const string }
			}
			Then struct{ Required []string }
		}
	}
	if err := json.Unmarshal(b, &schema); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(schema.Properties["kind"].Enum, []string{Request, Issued, Observed, Tripwire, Violation, Intel}) ||
		!slices.Equal(schema.Properties["trust_level"].Enum, []string{"untrusted", "observed", "trusted", "verified"}) ||
		slices.Contains(schema.Required, "actor_ref") || slices.Contains(schema.Required, "session_ref") {
		t.Fatal("schema does not match event contract")
	}
	var requiresSession []string
	for _, rule := range schema.AllOf {
		if slices.Contains(rule.Then.Required, "session_ref") {
			requiresSession = append(requiresSession, rule.If.Properties["kind"].Const)
		}
	}
	if !slices.Equal(requiresSession, []string{Issued}) {
		t.Fatal(requiresSession)
	}
	allowed := regexp.MustCompile(schema.Defs["id"].Pattern)
	blocked := regexp.MustCompile(schema.Defs["id"].Not.Pattern)
	for _, ref := range []string{"a", "perimeter_2", "Cookie_test", "api-key", "BEARER", "GhP_test", "x@y", ""} {
		if (allowed.MatchString(ref) && !blocked.MatchString(ref)) != ValidRef(ref) {
			t.Fatal("schema reference mismatch", ref)
		}
	}
}
