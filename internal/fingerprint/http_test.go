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
