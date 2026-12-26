package ingest

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/0xauditx/trailglass/internal/event"
)

const combinedSample = `192.0.2.1 - local-user [01/Jan/2026:02:00:00 +0200] "GET /api/v1/users/1042?private HTTP/1.1" 403 - "https://example.test/?private" "curl/8.0 \"quoted\""`
const albSample = `https 2026-01-01T00:00:00.000000Z app/example 192.0.2.1:5000 192.0.2.2:443 0.000 0.001 0.000 403 401 100 200 "GET https://example.test:443/api/v1/users/1042?private HTTP/2.0" "curl/8.0 second word" TLS_AES_128_GCM_SHA256 TLSv1.3 - "Root=ignored" "-" - -`
const cfSample = `{"EdgeStartTimestamp":1767225600000000000,"ClientIP":"192.0.2.1","ClientRequestMethod":"GET","ClientRequestURI":"/api/v1/users/1042?private","EdgeResponseStatus":403,"ClientRequestUserAgent":"curl/8.0","RayID":"1234567890abcdef","JA4":"t13d1516h2_8daaf6152771_02713d6af862","BotScore":7,"Headers":{"Authorization":"ignored"}}`

func TestAccessRecords(t *testing.T) {
	g := Gateway{Tenant: "local", Key: make([]byte, 32), Trusted: true}
	v, err := g.ParseNginxLog([]byte(nginx))
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		source, sample string
		parse          func([]byte) (AccessRecord, error)
		project        Parser
	}{
		{"nginx_combined", combinedSample, g.NginxCombined, g.ParseNginxCombined},
		{"aws_alb", albSample, g.AWSALB, g.ParseAWSALB},
		{"cloudflare_json", cfSample, g.CloudflareJSON, g.ParseCloudflareJSON},
	}
	for _, tc := range cases {
		t.Run(tc.source, func(t *testing.T) {
			r, err := tc.parse([]byte(tc.sample))
			if err != nil || r.Source != tc.source || r.NetworkRef != v.NetworkRef || r.RouteGroup != "api_read" || r.RouteTemplate != "/api/v1/users/{id}" || r.WorkloadClass != "script_curl" || r.Trusted() || r.SessionRef != "" || r.Status != 403 || !r.EventTime.Equal(v.EventTime) {
				t.Fatalf("incorrect projection: %+v %v", r, err)
			}
			switch tc.source {
			case "aws_alb":
				if r.TargetStatus != 401 || r.TLSCipher != "TLS_AES_128_GCM_SHA256" || r.TLSProtocol != "TLSv1.3" {
					t.Fatal("ALB target and TLS metadata")
				}
			case "cloudflare_json":
				if r.JA4 != "t13d1516h2_8daaf6152771_02713d6af862" || r.BotScore == nil || *r.BotScore != 7 || r.EventID != "1234567890abcdef" {
					t.Fatal("Cloudflare metadata")
				}
			}
			canonical, err := tc.project([]byte(tc.sample))
			if err != nil || canonical != r.Event {
				t.Fatal("unstable projection")
			}
			data, err := json.Marshal(r)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = event.ParseEvent(data); err != nil {
				t.Fatal(err)
			}
			for _, bad := range []string{"private", "local-user", "192.0.2.", "curl/", "/api/", "example.test", "Authorization", "TLS_AES", "t13d"} {
				if bytes.Contains(data, []byte(bad)) {
					t.Fatal("unexpected private or noncanonical field")
				}
			}
			for _, bad := range []string{"", tc.sample[:25], strings.Repeat(" ", event.MaxBytes) + tc.sample, strings.Replace(tc.sample, "192.0.2.1", "invalid", 1), strings.Replace(tc.sample, "403", "999", 1)} {
				if _, err := tc.project([]byte(bad)); err == nil {
					t.Fatal("invalid access record accepted")
				}
			}
		})
	}
	other := g
	other.Tenant = "another"
	x, err := other.ParseNginxCombined([]byte(combinedSample))
	if err != nil || x.NetworkRef == v.NetworkRef {
		t.Fatal("cross-tenant network reference")
	}
}

func TestAccessVariants(t *testing.T) {
	g := Gateway{Tenant: "local", Key: make([]byte, 32)}
	alb := strings.NewReplacer("192.0.2.1:5000", "[2001:db8::1]:80", "403 401", "502 -", "TLS_AES_128_GCM_SHA256 TLSv1.3", "- -").Replace(albSample)
	r, err := g.AWSALB([]byte(alb))
	if err != nil || r.Status != 502 || r.TargetStatus != 0 || r.TLSCipher != "" || r.TLSProtocol != "" {
		t.Fatal("ALB unavailable target", err)
	}
	withoutBrackets, err := g.ParseAWSALB([]byte(strings.Replace(alb, "[2001:db8::1]", "2001:db8::1", 1)))
	if err != nil || withoutBrackets.NetworkRef != r.NetworkRef {
		t.Fatal("ALB IPv6 client", err)
	}
	minimal, _, _ := strings.Cut(cfSample, `,"JA4"`)
	for _, stamp := range []string{`"2026-01-01T00:00:00Z"`, "1767225600", "1767225600000", `"1767225600000000"`} {
		line := strings.Replace(minimal+"}", "1767225600000000000", stamp, 1)
		r, err := g.CloudflareJSON([]byte(line))
		if err != nil || r.JA4 != "" || r.BotScore != nil || !r.EventTime.Equal(time.Unix(1767225600, 0)) {
			t.Fatal("optional metadata or timestamp", err)
		}
	}
	for _, bad := range []string{cfSample + "{}", minimal + `,"RayID":"other"}`, minimal + `,"BotScore":101}`, minimal + `,"JA4":"invalid"}`} {
		if _, err := g.CloudflareJSON([]byte(bad)); err == nil {
			t.Fatal("bad Logpush record accepted")
		}
	}
}

func FuzzParseNginxCombined(f *testing.F) {
	fuzz(f, combinedSample, Gateway{Tenant: "local", Key: make([]byte, 32)}.ParseNginxCombined)
}

func FuzzParseAWSALB(f *testing.F) {
	fuzz(f, albSample, Gateway{Tenant: "local", Key: make([]byte, 32)}.ParseAWSALB)
}

func FuzzParseCloudflareJSON(f *testing.F) {
	fuzz(f, cfSample, Gateway{Tenant: "local", Key: make([]byte, 32)}.ParseCloudflareJSON)
}
