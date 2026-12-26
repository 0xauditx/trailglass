package fingerprint

import (
	"net/http"
	"strings"
)

// Profile is either an exact JA4_c stack sample or a case-insensitive
// literal matcher on User-Agent (default) or a named client hint.
type Profile struct {
	ID       string `json:"id"`
	Severity string `json:"severity"`
	Source   string `json:"source,omitempty"`
	JA4C     string `json:"ja4_c,omitempty"`
	Stack    string `json:"stack,omitempty"`
	Family   string `json:"family,omitempty"`
	Header   string `json:"header,omitempty"`
	Match    string `json:"match,omitempty"`
	Value    string `json:"value,omitempty"`
}

type SignalResult struct {
	JA4C                                               string
	MatchedProfileIDs                                  []string
	StackMismatch, ProxyMITMSuspected, ScannerDetected bool
	ToolFamily                                         string
	Reasons                                            []string
}

func familyFlags(family string) (scanner, automation bool) {
	scanner = strings.HasPrefix(family, "scanner_")
	return scanner, scanner || strings.HasPrefix(family, "agent_") || strings.HasPrefix(family, "script_") || family == "headless_browser"
}

// ClassifyToolFamily identifies self-reported tools. A generic MCP protocol
// header alone neither identifies a particular client nor implies a scanner.
func ClassifyToolFamily(ua string, headers http.Header) (family string, isScanner bool, isAutomation bool) {
	s := strings.ToLower(ua)
	python := strings.Contains(s, "python")
	for word := range strings.FieldsFuncSeq(s, func(r rune) bool { return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9') }) {
		switch word {
		case "httpx":
			if python {
				continue
			}
			fallthrough
		case "nuclei", "ffuf", "katana", "sqlmap", "dalfox", "bbot":
			return "scanner_" + word, true, true
		}
	}
	if strings.Contains(s, "norma/") {
		return "agent_norma", false, true
	}
	if strings.Contains(s, "artex") {
		return "agent_mcp", false, true
	}
	for _, key := range []string{"Mcp-Client", "Mcp-Client-Name", "X-Mcp-Client", "X-Mcp-Client-Name", "Mcp-User-Agent", "X-Mcp-User-Agent", "Sec-Ch-Ua"} {
		if strings.Contains(strings.ToLower(headers.Get(key)), "artex") {
			return "agent_mcp", false, true
		}
	}
	hints := strings.ToLower(headers.Get("Sec-Ch-Ua"))
	if strings.Contains(s, "headlesschrome") || strings.Contains(s, "headlesschromium") || strings.Contains(s, "playwright") || strings.Contains(hints, "headless") || strings.Contains(hints, "playwright") {
		return "headless_browser", false, true
	}
	family = ClassifyUA(ua)
	isScanner, isAutomation = familyFlags(family)
	return
}

func (p Profile) matches(s string) bool {
	if p.Value == "" {
		return false
	}
	value := strings.ToLower(p.Value)
	switch p.Match {
	case "exact":
		return s == value
	case "prefix":
		return strings.HasPrefix(s, value)
	case "substring":
		return strings.Contains(s, value)
	}
	return false
}

// MatchSignals correlates client hints and TLS without assigning identity.
// In particular, the same TLS stack can be shared by unrelated applications.
func MatchSignals(ja4, ua string, req *http.Request, profiles []Profile) SignalResult {
	var h http.Header
	if req != nil {
		h = req.Header
	}
	family, scanner, automation := ClassifyToolFamily(ua, h)
	result := SignalResult{JA4C: ParseJA4(ja4).C, ToolFamily: family, ScannerDetected: scanner}
	browser := strings.HasPrefix(ClassifyUA(ua), "browser_")
	lower := strings.ToLower(ua)
	// Resolve HTTP hints first so the order of TLS and HTTP entries is immaterial.
	for _, p := range profiles {
		if p.JA4C != "" {
			continue
		}
		s := lower
		if p.Header != "" {
			s = strings.ToLower(h.Get(p.Header))
		}
		if !p.matches(s) {
			continue
		}
		result.MatchedProfileIDs = append(result.MatchedProfileIDs, p.ID)
		scan, auto := familyFlags(p.Family)
		if scan || !automation && (auto || result.ToolFamily == "other") {
			result.ToolFamily = p.Family
		}
		result.ScannerDetected = result.ScannerDetected || scan
		automation = automation || auto
	}
	// Preserve the known contradiction even when no community pack is
	// supplied. A configured copy contributes its ID only once.
	knownProxy := result.JA4C == "ab7e3b40a677" && (browser || automation)
	hasProxyID := false
	for _, p := range profiles {
		if p.JA4C == "" || p.JA4C != result.JA4C {
			continue
		}
		if p.Stack == "proxy" {
			if !browser && !automation {
				continue
			}
			result.ProxyMITMSuspected = true
		}
		result.MatchedProfileIDs = append(result.MatchedProfileIDs, p.ID)
		hasProxyID = hasProxyID || p.ID == "proxy_mitm_go"
		if browser && (p.Stack == "proxy" || p.Stack == "non_browser") {
			result.StackMismatch = true
			result.ProxyMITMSuspected = true
		}
	}
	if knownProxy {
		result.ProxyMITMSuspected = true
		result.StackMismatch = browser
		if !hasProxyID {
			result.MatchedProfileIDs = append(result.MatchedProfileIDs, "proxy_mitm_go")
		}
	}
	if result.StackMismatch {
		result.Reasons = append(result.Reasons, "ja4c_browser_contradiction")
	}
	return result
}
