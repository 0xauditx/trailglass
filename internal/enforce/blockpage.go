package enforce

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"mime"
	"net/http"
	"regexp"
	"strconv"
	"strings"
)

// The coordinator issues opaque d_ references. Never render arbitrary text.
var decisionReference = regexp.MustCompile(`^d_[A-Za-z0-9_-]{1,64}$`)

// WriteBudgetExceeded exposes only the decision reference and retry guidance.
func WriteBudgetExceeded(w http.ResponseWriter, decisionID, scope, unit string, retryAfter int) {
	code, retryAfter := budgetHeaders(w.Header(), scope, unit, retryAfter)
	w.WriteHeader(http.StatusTooManyRequests)
	json.NewEncoder(w).Encode(struct {
		Error      string `json:"error"`
		RetryAfter int    `json:"retry_after,omitempty"`
		DecisionID string `json:"decision_id"`
	}{code, max(0, retryAfter), decisionID})
}

func budgetHeaders(h http.Header, scope, unit string, retryAfter int) (string, int) {
	code := "export_budget_exhausted"
	switch unit {
	case "inflight":
		code = "export_concurrency_limit"
	case "request_too_large":
		code = "export_request_too_large"
		retryAfter = 0
	}
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "private, no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Trailglass-Budget-Scope", scope)
	h.Set("X-Trailglass-Budget-Unit", unit)
	h.Del("Retry-After")
	if retryAfter > 0 {
		h.Set("Retry-After", strconv.Itoa(retryAfter))
	}
	return code, retryAfter
}

// AcceptsJSON honors explicit exclusions even in the presence of a wildcard.
func AcceptsJSON(r *http.Request) bool {
	lines := r.Header.Values("Accept")
	if len(lines) == 0 {
		return true
	}
	best, allowed := 0, false
	for _, line := range lines {
		for part := range strings.SplitSeq(line, ",") {
			media, params, err := mime.ParseMediaType(part)
			if err != nil {
				continue
			}
			var rank int
			switch media {
			case "application/json":
				rank = 3
			case "application/*":
				rank = 2
			case "*/*":
				rank = 1
			default:
				continue
			}
			if rank < best {
				continue
			}
			q := 1.0
			if raw, ok := params["q"]; ok {
				q, err = strconv.ParseFloat(raw, 64)
			}
			best, allowed = rank, err == nil && q > 0 && q <= 1
		}
	}
	return allowed
}

// WriteMCPError receives a validated, bounded scalar ID from the inspector.
// It is reflected only to this client and never becomes a decision field.
func WriteMCPError(w http.ResponseWriter, id json.RawMessage, tool, decisionID, scope, unit string, retryAfter int) {
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "private, no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Trailglass-Decision", decisionID)
	code, message := -32003, "MCP tool blocked by policy or call limit"
	data := map[string]any{"error": "mcp_tool_blocked", "decision_id": decisionID}
	if unit != "" {
		reason, wait := budgetHeaders(h, scope, unit, retryAfter)
		data["error"], data["scope"], data["unit"] = reason, scope, unit
		code, message = -32029, "Export budget exhausted"
		switch unit {
		case "inflight":
			message = "Export concurrency limit reached"
		case "request_too_large":
			message = "Export request too large, reduce the page size"
		}
		if tool != "" {
			message += " for " + tool
		}
		if wait > 0 {
			data["retry_after"] = wait
			message += fmt.Sprintf(" (retry after %ds or narrow your query)", wait)
		}
	}
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]any{
		"jsonrpc": "2.0", "id": id,
		"error": map[string]any{"code": code, "message": message, "data": data},
	})
}

// PrefersHTML reports whether a GET explicitly prefers HTML.
// Wildcards alone are not a signal of interactive navigation. Treat a
// tie with explicit JSON (including vendor JSON) as an API request.
func PrefersHTML(r *http.Request) bool {
	if r.Method != http.MethodGet {
		return false
	}
	var html, json float64
	for _, line := range r.Header.Values("Accept") {
		for part := range strings.SplitSeq(line, ",") {
			media, params, err := mime.ParseMediaType(part)
			if err != nil {
				continue
			}
			q := 1.0
			if value, ok := params["q"]; ok {
				q, err = strconv.ParseFloat(value, 64)
				if err != nil || !(q > 0 && q <= 1) {
					continue
				}
			}
			switch {
			case media == "text/html":
				html = max(html, q)
			case media == "application/json" || strings.HasSuffix(media, "+json"):
				json = max(json, q)
			}
		}
	}
	return html > json
}

// WriteBlock serves a support reference for browser navigations and preserves
// the API error contract for all other requests.
func WriteBlock(w http.ResponseWriter, r *http.Request, decisionID string) {
	h := w.Header()
	h.Set("Cache-Control", "private, no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	if !PrefersHTML(r) {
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
:root{color-scheme:dark;--bg:#0E1116;--panel:#14181E;--line:#2B313B;--ink:#F2F4F6;--muted:#A5ADB8;--accent:#2DD4BF;--accent-ink:#071A16}
@media (prefers-color-scheme: light){
 :root{color-scheme:light;--bg:#FAFAF9;--panel:#FFFFFF;--line:#E4E4E7;--ink:#18181B;--muted:#52525B;--accent:#087F68;--accent-ink:#FFFFFF}
}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;min-height:100dvh;display:grid;place-items:center;padding:1rem;background:var(--bg);color:var(--ink);font:1rem/1.55 system-ui,sans-serif;font-variant-numeric:tabular-nums}
main{width:min(100%,28rem);min-width:0;text-align:center;padding:clamp(1.5rem,6vw,2.5rem);border:1px solid var(--line);border-radius:10px;background:var(--panel)}
header{display:inline-flex;align-items:center;gap:.55rem;color:var(--ink);font-size:.95rem;font-weight:650;letter-spacing:-.03em}
svg{display:block;color:var(--accent)}
h1{font-size:clamp(1.35rem,5vw,1.65rem);line-height:1.25;letter-spacing:-.035em;font-weight:650;margin:1.5rem 0 .65rem}
p{margin:.7rem 0 0;color:var(--muted);font-size:.9375rem}
code{display:block;overflow-wrap:anywhere;background:var(--bg);border:1px solid var(--line);padding:.7rem .85rem;margin-top:1rem;border-radius:6px;font:500 .875rem/1.45 ui-monospace,SFMono-Regular,Consolas,monospace}
progress{display:block;width:100%;height:.4rem;margin:1.65rem 0 .75rem;accent-color:var(--accent)}
[role=status]{font-size:.875rem;font-variant-numeric:tabular-nums}
button{margin-top:1.25rem;border:0;border-radius:6px;background:var(--accent);color:var(--accent-ink);padding:.68rem 1.2rem;font:inherit;font-size:.9375rem;font-weight:600;cursor:pointer}
</style></head><body><main>
<header><svg aria-hidden="true" width="34" height="26" viewBox="0 0 34 26" fill="none" stroke="currentColor" stroke-width="2">
<rect x="1" y="5" width="32" height="16" rx="4"/>
<path d="M6 10v6m5-6v6m5-6v6m6-14v22" stroke-linecap="round"/></svg>Trailglass</header>
<h1>` + heading + `</h1>`
}
