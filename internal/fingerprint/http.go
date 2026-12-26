package fingerprint

import (
	"net/http"
	"strconv"
	"strings"
)

// ClassifyUA returns a self-reported class. Even "authorized_bot" is only
// a UA hint and must never grant allowlist or workload privileges.
func ClassifyUA(ua string) string {
	s := strings.ToLower(ua)
	switch {
	case strings.Contains(s, "googlebot"), strings.Contains(s, "bingbot"), strings.Contains(s, "authorized_bot"), strings.Contains(s, "authorized-bot"):
		return "authorized_bot"
	case strings.Contains(s, "go-http-client/"):
		return "script_go"
	case strings.Contains(s, "python"), strings.Contains(s, "httpx/"), strings.Contains(s, "aiohttp/"), strings.HasPrefix(s, "requests/"):
		return "script_python"
	case strings.Contains(s, "curl/"):
		return "script_curl"
	case strings.Contains(s, "firefox/"), strings.Contains(s, "fxios/"):
		return "browser_firefox"
	case strings.Contains(s, "chrome/"), strings.Contains(s, "chromium/"), strings.Contains(s, "crios/"):
		return "browser_chrome"
	case strings.Contains(s, "safari/"):
		return "browser_safari"
	default:
		return "other"
	}
}

// HeaderMismatch reads only browser metadata. Browsers may omit these
// headers for privacy; none of these reasons proves malicious intent.
func HeaderMismatch(ja4, ua string, req *http.Request) (bool, []string) {
	if !strings.HasPrefix(ClassifyUA(ua), "browser_") {
		return false, nil
	}
	var reasons []string
	if req != nil {
		h := req.Header
		if h.Get("Sec-Fetch-Site") == "" && h.Get("Sec-Fetch-Mode") == "" && h.Get("Sec-Fetch-Dest") == "" && h.Get("Sec-Fetch-User") == "" {
			reasons = append(reasons, "missing_sec_fetch")
		}
		if h.Get("Accept-Language") == "" {
			reasons = append(reasons, "missing_accept_language")
		}
	}
	if prefix, _, _ := strings.Cut(ja4, "_"); len(prefix) == 10 && prefix[0] == 't' {
		c, ec := strconv.Atoi(prefix[4:6])
		e, ee := strconv.Atoi(prefix[6:8])
		// Small client stacks often omit ALPN or advertise very few
		// ciphers/extensions. Unknown or absent TLS is not a mismatch.
		if ec == nil && ee == nil && (prefix[8:] == "00" || c < 6 || e < 6) {
			reasons = append(reasons, "non_browser_ja4")
		}
	}
	return len(reasons) > 0, reasons
}
