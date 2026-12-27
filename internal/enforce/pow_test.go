package enforce

import (
	"context"
	"fmt"
	"net/http/httptest"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestBrowserChallengePage(t *testing.T) {
	p, err := NewPoW(make([]byte, 32), 12)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("GET", "/private-path?secret=private-query", nil)
	r.Header.Set("Accept", "text/html")
	w := httptest.NewRecorder()
	p.Challenge(w, r, "private-tenant", "private-session", 429)
	body := w.Body.String()
	if w.Code != 429 || w.Header().Get("Content-Type") != "text/html; charset=utf-8" {
		t.Fatal("expected HTML challenge")
	}
	match := regexp.MustCompile(`(?s)<script nonce="([A-Za-z0-9_-]+)">(.*?)</script>`).FindStringSubmatch(body)
	if match == nil {
		t.Fatal("missing verification script")
	}
	nonce, script := match[1], match[2]
	want := "default-src 'none'; script-src 'nonce-" + nonce + "'; style-src 'nonce-" + nonce + "'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
	if w.Header().Get("Content-Security-Policy") != want {
		t.Fatal("incorrect challenge CSP")
	}
	token := w.Header().Get("X-Trailglass-Challenge")
	for _, part := range []string{`<style nonce="` + nonce + `">`, "<noscript>", "<progress", `role="status"`, `type="button"`, "Retry check", `value="` + token + `"`, "Verifying your browser", "setTimeout", "prefers-color-scheme: light"} {
		if !strings.Contains(body, part) {
			t.Errorf("missing %q", part)
		}
	}
	for _, part := range []string{"innerHTML", "onclick=", "style=", "{{", "PLACEHOLDER", "__NONCE__", "__TOKEN__", "%!", "private-"} {
		if strings.Contains(body, part) {
			t.Errorf("unexpected %q", part)
		}
	}
	t.Run("JavaScript", func(t *testing.T) {
		node, err := exec.LookPath("node")
		if err != nil {
			t.Skip("Node.js unavailable for script validation")
		}
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		// Run the emitted script with Web Crypto and a minimal form, then
		// have the Go verifier check the actual submitted solution.
		harness := fmt.Sprintf(`
const window = {isSecureContext:true, crypto:require('crypto').webcrypto};
const crypto = window.crypto;
const location = {pathname:'/check', search:'?page=1'};
const elements = {token:{value:%q}, solution:{}, return:{}};
const formStub = {elements, submit(){
  if (elements.return.value !== '/check?page=1') throw Error('return path');
  process.stdout.write(String(elements.solution.value));
}};
const document = {forms:[formStub], getElementById:()=>({}), querySelector:()=>({addEventListener(){}})};
`, token)
		cmd := exec.CommandContext(ctx, node, "-")
		cmd.Stdin = strings.NewReader(harness + script)
		out, err := cmd.CombinedOutput()
		if err != nil || !p.Verify("private-tenant", "private-session", token, string(out)) {
			t.Fatalf("script did not submit a valid proof: %v %s", err, out)
		}
	})
}

func TestChallengeAPIContract(t *testing.T) {
	p, err := NewPoW(make([]byte, 32), 12)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("Accept", "application/json")
	w := httptest.NewRecorder()
	p.Challenge(w, r, "tenant", "scope", 429)
	token := w.Header().Get("X-Trailglass-Challenge")
	want := `{"algorithm":"SHA-256(token + '.' + solution)","difficulty":12,"encoding":"application/x-www-form-urlencoded","method":"POST","token":"` + token + `","verify":"/__trailglass/pow/verify"}` + "\n"
	if w.Code != 429 || token == "" || w.Header().Get("Content-Type") != "application/json" || w.Body.String() != want {
		t.Fatal("challenge API contract changed")
	}
}

func TestBlockPageReference(t *testing.T) {
	r := httptest.NewRequest("GET", "/private-path", nil)
	r.Header.Set("Accept", "text/html")
	for _, id := range []string{"d_ABC-123_xyz", `d_"><script>alert(1)</script>`, "d_bad\nheader", "d_" + strings.Repeat("a", 65), "session_private"} {
		w := httptest.NewRecorder()
		WriteBlock(w, r, id)
		body := w.Body.String()
		if w.Code != 403 || w.Header().Get("Content-Type") != "text/html; charset=utf-8" || !strings.Contains(body, "Request blocked by API protection") {
			t.Fatal("expected HTML block")
		}
		m := regexp.MustCompile(`<style nonce="([A-Za-z0-9_-]+)">`).FindStringSubmatch(body)
		if m == nil || w.Header().Get("Content-Security-Policy") != "default-src 'none'; style-src 'nonce-"+m[1]+"'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'" {
			t.Fatal("incorrect block CSP")
		}
		valid := id == "d_ABC-123_xyz"
		if strings.Contains(body, id) != valid || strings.Contains(body, "<code>") != valid || strings.Contains(body, "<script") || strings.Contains(body, "private-path") {
			t.Errorf("incorrect handling of reference %q", id)
		}
	}
}

func TestBlockAPIContract(t *testing.T) {
	for _, tc := range []struct{ method, accept string }{
		{"GET", ""}, {"GET", "*/*"}, {"GET", "application/json"}, {"GET", "text/html, application/json"},
		{"POST", "text/html"}, {"PUT", "text/html"}, {"DELETE", "text/html"},
	} {
		r := httptest.NewRequest(tc.method, "/", nil)
		r.Header.Set("Accept", tc.accept)
		w := httptest.NewRecorder()
		WriteBlock(w, r, "d_ABC123")
		if w.Code != 403 || w.Header().Get("Content-Type") != "application/json" || w.Body.String() != `{"decision_id":"d_ABC123","error":"forbidden"}`+"\n" {
			t.Errorf("block API contract changed for %s %q", tc.method, tc.accept)
		}
	}
}

func TestChallengeAndBlockNegotiation(t *testing.T) {
	p, err := NewPoW(make([]byte, 32), 12)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		accept string
		html   bool
	}{
		{"*/*", false}, {"text/html;q=0", false}, {"text/html;q=0.3, application/json;q=0.8", false},
		{"text/html, application/problem+json", false}, {"Text/HTML;q=0.8, application/json;q=0.2", true},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Add("Accept", "*/*")
		r.Header.Add("Accept", tc.accept)
		block, challenge := httptest.NewRecorder(), httptest.NewRecorder()
		WriteBlock(block, r, "d_test")
		p.Challenge(challenge, r, "tenant", "reader", 429)
		for _, w := range []*httptest.ResponseRecorder{block, challenge} {
			if strings.HasPrefix(w.Header().Get("Content-Type"), "text/html") != tc.html || PrefersHTML(r) != tc.html {
				t.Fatal(tc.accept, w.Code, w.Header().Get("Content-Type"))
			}
		}
	}
}
