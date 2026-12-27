package enforce

import (
	"crypto/rand"
	"encoding/json"
	"net/http"
	"regexp"
	"strconv"
	"strings"
)

// The coordinator issues opaque d_ references. Never render arbitrary text.
var decisionReference = regexp.MustCompile(`^d_[A-Za-z0-9_-]{1,64}$`)

// WriteBudgetExceeded exposes only the decision reference and retry guidance.
func WriteBudgetExceeded(w http.ResponseWriter, decisionID, scope, unit string, retryAfter int) {
	code := "export_budget_exhausted"
	switch unit {
	case "inflight":
		code = "export_concurrency_limit"
	case "request_too_large":
		code = "export_request_too_large"
		retryAfter = 0
	}
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "private, no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Trailglass-Budget-Scope", scope)
	h.Set("X-Trailglass-Budget-Unit", unit)
	h.Del("Retry-After")
	if retryAfter > 0 {
		h.Set("Retry-After", strconv.Itoa(retryAfter))
	}
	w.WriteHeader(http.StatusTooManyRequests)
	json.NewEncoder(w).Encode(struct {
		Error      string `json:"error"`
		RetryAfter int    `json:"retry_after,omitempty"`
		DecisionID string `json:"decision_id"`
	}{code, max(0, retryAfter), decisionID})
}

// WriteBlock serves a support reference for browser navigations and preserves
// the API error contract for all other requests.
func WriteBlock(w http.ResponseWriter, r *http.Request, decisionID string) {
	h := w.Header()
	h.Set("Cache-Control", "private, no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	accept := r.Header.Get("Accept")
	if r.Method != http.MethodGet || !strings.Contains(accept, "text/html") || strings.Contains(accept, "application/json") {
		h.Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		json.NewEncoder(w).Encode(map[string]string{"error": "forbidden", "decision_id": decisionID})
		return
	}

	nonce := rand.Text()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'nonce-"+nonce+"'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
	w.WriteHeader(http.StatusForbidden)
	reference := ""
	if decisionReference.MatchString(decisionID) {
		reference = `<p>Share this decision ID with support if you need help.</p><code>` + decisionID + `</code>`
	}
	w.Write([]byte(pageStart(nonce, "403 Access Blocked") + `
<p>Request blocked by API protection</p>` + reference + `
</main></body></html>`))
}

// pageStart takes a fresh nonce and a static heading.
func pageStart(nonce, heading string) string {
	return `<!doctype html>
<html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>` + heading + ` · Trailglass</title>
<style nonce="` + nonce + `">
:root{color-scheme:dark;--bg:#080e15;--panel:#101b27;--line:#293b4b;--ink:#f2f7fc;--muted:#b0c1d1;--accent:#58e4bf}
@media (prefers-color-scheme: light){
 :root{color-scheme:light;--bg:#f1f6f8;--panel:#fff;--line:#d6e3e8;--ink:#102132;--muted:#465d70;--accent:#00745e}
}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;min-height:100dvh;display:grid;place-items:center;padding:1rem;background:var(--bg);color:var(--ink);font:1rem/1.55 system-ui,sans-serif}
main{width:min(100%,29rem);min-width:0;text-align:center;padding:clamp(1.25rem,6vw,2.75rem);border:1px solid var(--line);border-radius:1.25rem;background:var(--panel);box-shadow:0 18px 60px #0002}
header{color:var(--accent);font-size:.78rem;font-weight:700;letter-spacing:.16em;text-transform:uppercase}
svg{display:block;margin:0 auto .7rem}
h1{font-size:clamp(1.4rem,5vw,1.75rem);line-height:1.2;letter-spacing:-.03em;margin:1.5rem 0 .75rem}
p{margin:.75rem 0 0;color:var(--muted)}
code{display:block;overflow-wrap:anywhere;background:var(--bg);padding:.75rem;margin-top:1rem;border-radius:.5rem}
progress{display:block;width:100%;height:.5rem;margin:1.75rem 0 .75rem;accent-color:var(--accent)}
[role=status]{font-size:.875rem;font-variant-numeric:tabular-nums}
button{margin-top:1.25rem;border:0;border-radius:.6rem;background:var(--accent);color:var(--bg);padding:.7rem 1.25rem;font:inherit;font-weight:650;cursor:pointer}
</style></head><body><main>
<header><svg aria-hidden="true" width="48" height="52" viewBox="0 0 48 52" fill="none" stroke="currentColor" stroke-width="3" stroke-linejoin="round" stroke-linecap="round">
<path d="M24 3 44 11v12q0 16-20 26Q4 39 4 23V11Z" fill="currentColor" fill-opacity=".09"/>
<path d="M15 18h18M24 18v16"/></svg>Trailglass</header>
<h1>` + heading + `</h1>`
}
