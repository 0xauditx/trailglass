package ingest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/0xauditx/trailglass/internal/event"
	"github.com/0xauditx/trailglass/internal/observability"
)

const valid = `{"schema_version":"1.0","event_time":"2026-01-01T00:00:00Z","observed_at":"2026-01-01T00:00:00Z","sequence":1,"source":"local","tenant_ref":"t","session_ref":"s","event_id":"one","kind":"http_access","route_group":"api_read","method":"GET","status":200,"trust_level":"observed"}`
const nginx = `{"time_iso8601":"2026-01-01T01:00:00+01:00","request_method":"GET","uri":"/admin/index?private#ignored","status":"200","remote_addr":"192.0.2.1","request_id":"r","x_session_ref":"s","tenant_ref":"override","trust_level":"trusted","x_marker_ref":"mr_test","x_tripwire":true}`
const envoy = `{"start_time":"2026-01-01T00:00:00Z","method":"POST","path":"/api/items#fragment","response_code":201,"downstream_remote_address":"192.0.2.1:9876","request_id":"r","authority":"ignored","x_actor_ref":"a"}`

func TestRead(t *testing.T) {
	var lines []LineError
	r := Reader{OnError: func(e LineError) { lines = append(lines, e) }}
	b := valid + strings.Repeat(" ", event.MaxBytes-len(valid)) + "\r\n{}\n" + strings.Repeat("x", 1<<20) + "\n" + valid
	emit := func(event.Event) error { return nil }
	stats, err := r.Read(strings.NewReader(b), emit)
	if err != nil || stats != (Stats{4, 2, 2}) || lines[0].Line != 2 || !lines[1].Oversize {
		t.Fatal(stats, err, lines)
	}
	r.Strict = true
	stats, err = r.Read(strings.NewReader(b), emit)
	if err == nil || stats.Lines != 2 {
		t.Fatal(stats, err)
	}
}

func TestGateways(t *testing.T) {
	g := Gateway{Tenant: "local", Key: make([]byte, 32)}
	a, err := g.ParseNginxLog([]byte(nginx))
	if err != nil || a.TenantRef != "local" || a.TrustLevel != "observed" || a.Kind != event.Request || a.MarkerRef != "" || a.RouteGroup != "admin" || a.Source != "nginx" || a.SessionRef != "s" {
		t.Fatal(a, err)
	}
	b, err := g.ParseEnvoyLog([]byte(envoy))
	if err != nil || b.NetworkRef != a.NetworkRef || !strings.HasPrefix(b.NetworkRef, "net_") || b.ActorRef != "a" || b.RouteGroup != "api_write" || b.Source != "envoy" || !a.EventTime.Equal(b.EventTime) {
		t.Fatal(b, err)
	}
	g.Trusted = true
	g.Tenant = "other"
	c, err := g.ParseNginxLog([]byte(nginx))
	if err != nil || c.NetworkRef == a.NetworkRef || c.Trusted() || c.Kind != event.Tripwire || c.MarkerRef != "mr_test" {
		t.Fatal(c, err)
	}
	observed, err := g.ParseNginxLog([]byte(strings.Replace(nginx, `"x_tripwire":true`, `"x_tripwire":false`, 1)))
	if err != nil || observed.Kind != event.Observed || observed.Trusted() {
		t.Fatal("gateway elevated a marker")
	}
	for _, bad := range []string{
		strings.Replace(nginx, "mr_test", "tg1.invalid", 1),
		strings.Replace(nginx, `"request_id":"r"`, `"request_id":"a","request_id":"b"`, 1),
		strings.Replace(nginx, "192.0.2.1", "not-an-address", 1),
	} {
		if _, err := g.ParseNginxLog([]byte(bad)); err == nil {
			t.Fatal("invalid gateway input")
		}
	}
	for path, route := range map[string]string{"/administer": "other", "/metadata#x": "metadata", "/a/../config": "config", "/tripwire/admin": "tripwire_admin", "/api": "api_read", "/healthz": "health", "/assets/index": "static", "/login": "auth", "/privilege": "privilege_boundary", "/private": "sensitive", "/.well-known": "discovery"} {
		if Route(path, "GET") != route {
			t.Fatal(path)
		}
	}
}

func fuzz(f *testing.F, log string, parse Parser) {
	f.Add([]byte(log))
	f.Add([]byte("{}"))
	f.Fuzz(func(t *testing.T, b []byte) {
		v, err := parse(b)
		if err != nil {
			return
		}
		data, err := json.Marshal(v)
		if err != nil || v.Trusted() || v.TenantRef != "local" || bytes.Contains(data, []byte("192.0.2.1")) {
			t.Fatal("gateway privacy")
		}
		if _, err = event.ParseEvent(data); err != nil {
			t.Fatal(err)
		}
	})
}

func FuzzParseNginxLog(f *testing.F) {
	fuzz(f, nginx, Gateway{Tenant: "local", Key: make([]byte, 32)}.ParseNginxLog)
}

func FuzzParseEnvoyLog(f *testing.F) {
	fuzz(f, envoy, Gateway{Tenant: "local", Key: make([]byte, 32)}.ParseEnvoyLog)
}

func TestFollow(t *testing.T) {
	p := t.TempDir() + "/access"
	write := func(s string) {
		t.Helper()
		if err := os.WriteFile(p, []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(valid + "\n" + valid[:50])
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	got := make(chan string, 8)
	done := make(chan error, 1)
	go func() {
		_, err := (Reader{Strict: true}).Follow(ctx, p, func(v event.Event) error { got <- v.EventID; return nil })
		done <- err
	}()
	expect := func(id string) {
		t.Helper()
		select {
		case v := <-got:
			if v != id {
				t.Fatal(v)
			}
		case err := <-done:
			t.Fatal(err)
		case <-time.After(3 * time.Second):
			t.Fatal("timeout", id)
		}
	}
	expect("one")
	f, err := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.WriteString(strings.Replace(valid, "one", "two", 1)[50:] + "\n")
	if e := f.Close(); err != nil || e != nil {
		t.Fatal(err, e)
	}
	expect("two")
	write(strings.Replace(valid, "one", "three", 1) + "\n")
	expect("three")
	if err = os.Rename(p, p+".old"); err != nil {
		t.Fatal(err)
	}
	write(strings.Replace(valid, "one", "four", 1) + "\n")
	expect("four")
	cancel()
	select {
	case err = <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("cancel")
	}
}

func TestHTTP(t *testing.T) {
	m := new(observability.Metrics)
	if _, err := NewServer("0.0.0.0:8788", nil, 1, event.MaxBytes, m); err == nil {
		t.Fatal("unauthenticated")
	}
	s, err := NewServer("", []byte("test"), 1, event.MaxBytes, m)
	if err != nil {
		t.Fatal(err)
	}
	post := func(token, b string, want int) {
		t.Helper()
		r := httptest.NewRequest("POST", "/v1/events", strings.NewReader(b))
		r.Header.Set("Content-Type", "application/x-ndjson; charset=utf-8")
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		s.HTTP.Handler.ServeHTTP(w, r)
		if w.Code != want || want == 202 && w.Body.String() != "{\"accepted\":2}\n" {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	post("", valid, 401)
	post("wrong", valid, 403)
	post("test", valid+"\n{}", 400)
	post("test", "", 400)
	post("test", strings.Repeat(" ", event.MaxBytes)+valid, 400)
	post("test", strings.Repeat(valid+"\n", 501), 400)
	post("test", strings.Repeat("x", maxBody+1), 413)
	post("test", valid+"\n"+valid, 202)
	post("test", valid, 429)
	s.Stop()
	post("test", valid, 503)
	if len(<-s.Batches()) != 2 {
		t.Fatal("partial batch")
	}
}
