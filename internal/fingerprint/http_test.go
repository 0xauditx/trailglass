package fingerprint

import (
	"net/http/httptest"
	"reflect"
	"testing"
)

func TestClassifyUA(t *testing.T) {
	for ua, want := range map[string]string{
		"Mozilla/5.0 Chrome/100 Safari/537.36": "browser_chrome",
		"Mozilla/5.0 Firefox/99":               "browser_firefox",
		"Mozilla/5.0 Safari/605.1":             "browser_safari",
		"Go-http-client/2.0":                   "script_go",
		"Python-requests/2.0":                  "script_python",
		"curl/8":                               "script_curl",
		"Googlebot/2.1 Chrome/100":             "authorized_bot",
		"":                                     "other",
	} {
		if got := ClassifyUA(ua); got != want {
			t.Errorf("got %s want %s", got, want)
		}
	}
}

func TestHeaderMismatch(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("Authorization", "redacted")
	original := r.Header.Clone()
	const ua = "Firefox/100"
	if bad, reasons := HeaderMismatch("unknown", ua, r); !bad || !reflect.DeepEqual(reasons, []string{"missing_sec_fetch", "missing_accept_language"}) {
		t.Fatal(reasons)
	}
	if !reflect.DeepEqual(original, r.Header) {
		t.Fatal("changed headers")
	}
	if bad, _ := HeaderMismatch("unknown", "curl/8", r); bad {
		t.Fatal("script flagged")
	}
	r.Header.Set("Accept-Language", "en")
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	if bad, reasons := HeaderMismatch(chromeJA4, "Chrome/100", r); bad {
		t.Fatal(reasons)
	}
	if bad, reasons := HeaderMismatch("t12i030200_000000000000_000000000000", ua, r); !bad || !reflect.DeepEqual(reasons, []string{"non_browser_ja4"}) {
		t.Fatal(reasons)
	}
	if bad, _ := HeaderMismatch("unknown", ua, nil); bad {
		t.Fatal("missing data flagged")
	}
}

func TestToolFamilies(t *testing.T) {
	for _, tt := range []struct {
		ua, family    string
		scanner, auto bool
	}{
		{"Nuclei/3", "scanner_nuclei", true, true}, {"Ffuf v2", "scanner_ffuf", true, true},
		{"katana", "scanner_katana", true, true}, {"sqlmap/1", "scanner_sqlmap", true, true},
		{"DalFox/2", "scanner_dalfox", true, true}, {"BBOT", "scanner_bbot", true, true},
		{"httpx/1", "scanner_httpx", true, true}, {"python-httpx/1", "script_python", false, true},
		{"norma/1", "agent_norma", false, true}, {"mcp ARTEX/1", "agent_mcp", false, true},
		{"Playwright/1", "headless_browser", false, true}, {"HeadlessChrome/1", "headless_browser", false, true},
		{"Go-http-client/1.1", "script_go", false, true}, {"curl/8", "script_curl", false, true},
		{"Mozilla Chrome/1", "browser_chrome", false, false}, {"Safari/1", "browser_safari", false, false},
		{"Firefox/1", "browser_firefox", false, false}, {"", "other", false, false},
	} {
		if f, s, a := ClassifyToolFamily(tt.ua, nil); f != tt.family || s != tt.scanner || a != tt.auto {
			t.Errorf("%q: %s %t %t", tt.ua, f, s, a)
		}
	}
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("MCP-Client-Name", "ARTEX")
	if f, s, a := ClassifyToolFamily("", r.Header); f != "agent_mcp" || s || !a {
		t.Fatal(f, s, a)
	}
	r.Header.Del("MCP-Client-Name")
	r.Header.Set("Sec-CH-UA", `"HeadlessChrome"`)
	if f, _, a := ClassifyToolFamily("Chrome/1", r.Header); f != "headless_browser" || !a {
		t.Fatal(f)
	}
}

func TestMatchSignals(t *testing.T) {
	const proxy = "t13d1516h2_8daaf6152771_ab7e3b40a677"
	s := MatchSignals(proxy, "Mozilla Chrome/100 Safari/1", nil, nil)
	if !s.ProxyMITMSuspected || !s.StackMismatch || s.JA4C != "ab7e3b40a677" || !reflect.DeepEqual(s.MatchedProfileIDs, []string{"proxy_mitm_go"}) || !reflect.DeepEqual(s.Reasons, []string{"ja4c_browser_contradiction"}) {
		t.Fatal(s)
	}
	if s := MatchSignals(proxy, "unknown", nil, nil); s.ProxyMITMSuspected || len(s.MatchedProfileIDs) != 0 {
		t.Fatal(s)
	}
	if s := MatchSignals(proxy, "nuclei", nil, nil); !s.ProxyMITMSuspected || !s.ScannerDetected || s.StackMismatch {
		t.Fatal(s)
	}
	if s := MatchSignals("invalid_ab7e3b40a677", "Chrome/1", nil, nil); s.StackMismatch || s.ProxyMITMSuspected {
		t.Fatal(s)
	}
	profiles := []Profile{{ID: "sample", Stack: "non_browser", JA4C: "02713d6af862"}, {ID: "hint", Family: "scanner_custom", Match: "exact", Header: "X-Mcp-Client", Value: "sample"}}
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("X-MCP-Client", "Sample")
	s = MatchSignals(chromeJA4, "Firefox/99", r, profiles)
	if !s.ProxyMITMSuspected || !s.StackMismatch || !s.ScannerDetected || s.ToolFamily != "scanner_custom" || len(s.MatchedProfileIDs) != 2 {
		t.Fatal(s)
	}
}
