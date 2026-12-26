package fingerprint

import (
	"crypto/tls"
	"slices"
	"strings"
	"testing"
)

const chromeJA4 = "t13d1516h2_8daaf6152771_02713d6af862"

func TestJA4(t *testing.T) {
	if JA4(nil) != "unknown" {
		t.Fatal("absent TLS")
	}
	hello := &tls.ClientHelloInfo{
		ServerName: "example.org", SupportedVersions: []uint16{0xfafa, 0x0303, 0x0304},
		SupportedProtos:  []string{"\xaa\xaa", "h2", "http/1.1"},
		CipherSuites:     []uint16{0x1a1a, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035},
		Extensions:       []uint16{0xaaaa, 0, 0x0010, 0x4469, 0x000a, 0x001b, 0x000d, 0x0023, 0x0005, 0xff01, 0x0012, 0x000b, 0x002d, 0x0033, 0x002b, 0x0017, 0xfe0d, 0x0a0a},
		SignatureSchemes: []tls.SignatureScheme{0x0403, 0x0804, 0x0401, 0x2a2a, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601},
	}
	c, e, s := slices.Clone(hello.CipherSuites), slices.Clone(hello.Extensions), slices.Clone(hello.SignatureSchemes)
	if got := JA4(hello); got != chromeJA4 {
		t.Fatal(got)
	}
	if !slices.Equal(c, hello.CipherSuites) || !slices.Equal(e, hello.Extensions) || !slices.Equal(s, hello.SignatureSchemes) {
		t.Fatal("mutated TLS input")
	}
	slices.Reverse(hello.CipherSuites)
	slices.Reverse(hello.Extensions)
	if got := JA4(hello); got != chromeJA4 {
		t.Fatal(got)
	}
	slices.Reverse(hello.SignatureSchemes)
	if JA4(hello) == chromeJA4 {
		t.Fatal("signature order lost")
	}
}

func TestJA4Boundaries(t *testing.T) {
	const blank = "_000000000000_000000000000"
	for _, tc := range []struct {
		hello tls.ClientHelloInfo
		want  string
	}{
		{tls.ClientHelloInfo{}, "t00i000000" + blank},
		{tls.ClientHelloInfo{CipherSuites: []uint16{0xaaaa}, Extensions: []uint16{0x0000, 0x0010}, ServerName: "192.0.2.10", SupportedProtos: []string{"http/1.1"}}, "t00i0002h1" + blank},
		{tls.ClientHelloInfo{SupportedVersions: []uint16{0x0303, 0x0301}, ServerName: "2001:db8::1", SupportedProtos: []string{"\xab\xcd"}, CipherSuites: []uint16{0x1301}, Extensions: []uint16{13}}, "t12i0101ad_0f2cb44170f4_06540eb5c95f"},
		{tls.ClientHelloInfo{CipherSuites: []uint16{0x1302, 0x1301}, Extensions: []uint16{13}, SignatureSchemes: []tls.SignatureScheme{0x0804, 0x0403}, SupportedProtos: []string{"x"}}, "t00i0201xx_62ed6f6ca7ad_b5b2a7d538fe"},
	} {
		if got := JA4(&tc.hello); got != tc.want {
			t.Errorf("got %s want %s", got, tc.want)
		}
	}
	if grease(0x1a2a) || !grease(0xeaea) {
		t.Fatal("GREASE pattern")
	}
	if !strings.HasPrefix(JA4(&tls.ClientHelloInfo{CipherSuites: make([]uint16, 101), Extensions: make([]uint16, 111)}), "t00i999900_") {
		t.Fatal("uncapped counts")
	}
}

func FuzzJA4(f *testing.F) {
	f.Add([]byte{0x1a, 0x1a, 0, 13, 0x13, 1}, "h2", "example.org")
	f.Add([]byte{}, "", "")
	f.Fuzz(func(t *testing.T, b []byte, protocol, sni string) {
		if len(b) > 65535 {
			t.Skip()
		}
		h := &tls.ClientHelloInfo{SupportedProtos: []string{protocol}, ServerName: sni}
		for i := 0; i+1 < len(b); i += 2 {
			v := uint16(b[i])<<8 | uint16(b[i+1])
			h.Extensions = append(h.Extensions, v)
			h.CipherSuites = append(h.CipherSuites, v)
			h.SignatureSchemes = append(h.SignatureSchemes, tls.SignatureScheme(v))
			h.SupportedVersions = append(h.SupportedVersions, v)
		}
		got := JA4(h)
		slices.Reverse(h.Extensions)
		slices.Reverse(h.CipherSuites)
		if !ParseJA4(got).Valid || len(got) != 36 || got[10] != '_' || got[23] != '_' || got != JA4(h) {
			t.Fatal("invalid or unstable fingerprint")
		}
	})
}

func TestParseJA4(t *testing.T) {
	want := ParsedJA4{Raw: chromeJA4, A: "t13d1516h2", B: "8daaf6152771", C: "02713d6af862", Proto: "t", Version: "13", SNI: "d", ALPN: "h2", Ciphers: 15, Extensions: 16, Valid: true}
	if got := ParseJA4(chromeJA4); got != want {
		t.Fatalf("%+v", got)
	}
	for _, raw := range []string{"", "unknown", chromeJA4 + "0", chromeJA4[:35] + "g", "q99" + chromeJA4[3:], "t13d-1" + chromeJA4[6:], "x" + chromeJA4[1:], strings.ReplaceAll(chromeJA4, "_", "-")} {
		if got := ParseJA4(raw); got != (ParsedJA4{Raw: raw}) {
			t.Errorf("accepted %q", raw)
		}
	}
}

func FuzzParseJA4(f *testing.F) {
	for _, seed := range []string{"", chromeJA4, "t13d1516h2_8daaf6152771_ab7e3b40a677", "invalid"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		p := ParseJA4(raw)
		if p.Raw != raw || p.Valid && (p.A+"_"+p.B+"_"+p.C != raw || p.Ciphers > 99 || p.Extensions > 99) || !p.Valid && p.C != "" {
			t.Fatal("inconsistent JA4")
		}
	})
}
