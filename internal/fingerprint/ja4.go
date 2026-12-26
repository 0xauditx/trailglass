// Package fingerprint extracts corroborating client signals, never identities.
package fingerprint

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// JA4 computes the TCP TLS client fingerprint. All sorting is on private
// copies, since crypto/tls still needs the original preference order.
func JA4(hello *tls.ClientHelloInfo) string {
	if hello == nil {
		return "unknown"
	}
	sni := "i"
	if _, err := netip.ParseAddr(hello.ServerName); hello.ServerName != "" && err != nil {
		sni = "d"
	}
	ciphers := filtered(hello.CipherSuites)
	extensions := filtered(hello.Extensions)
	n := len(extensions)
	// SNI and ALPN contribute to the count and are encoded separately in
	// the prefix. Signature schemes retain their wire order.
	extensions = slices.DeleteFunc(extensions, func(id uint16) bool { return id == 0 || id == 16 })
	slices.Sort(ciphers)
	slices.Sort(extensions)
	ext := codes(extensions)
	if sig := codes(filtered(hello.SignatureSchemes)); sig != "" {
		ext += "_" + sig
	}
	return fmt.Sprintf("t%s%s%02d%02d%s_%s_%s", version(hello.SupportedVersions), sni,
		min(99, len(ciphers)), min(99, n), alpn(hello.SupportedProtos), digest(codes(ciphers)), digest(ext))
}

func grease(v uint16) bool {
	return byte(v>>8) == byte(v) && v&15 == 10
}

func filtered[T ~uint16](values []T) []uint16 {
	out := make([]uint16, 0, len(values))
	for _, v := range values {
		if !grease(uint16(v)) {
			out = append(out, uint16(v))
		}
	}
	return out
}

func version(versions []uint16) string {
	var highest uint16
	for _, v := range versions {
		if !grease(v) {
			highest = max(highest, v)
		}
	}
	switch highest {
	case tls.VersionTLS13:
		return "13"
	case tls.VersionTLS12:
		return "12"
	case tls.VersionTLS11:
		return "11"
	case tls.VersionTLS10:
		return "10"
	case tls.VersionSSL30:
		return "s3"
	case 0x0002:
		return "s2"
	}
	return "00"
}

const digits = "0123456789abcdef"

func alpn(protos []string) string {
	for _, p := range protos {
		if len(p) == 0 || len(p) == 2 && grease(uint16(p[0])<<8|uint16(p[1])) {
			continue
		}
		a, b := p[0], p[len(p)-1]
		if !alphanumeric(a) || !alphanumeric(b) {
			a, b = digits[a>>4], digits[b&15]
		}
		return string([]byte{a, b})
	}
	return "00"
}

func alphanumeric(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9'
}

func codes(values []uint16) string {
	var b strings.Builder
	b.Grow(len(values) * 5)
	for i, v := range values {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteByte(digits[v>>12])
		b.WriteByte(digits[v>>8&15])
		b.WriteByte(digits[v>>4&15])
		b.WriteByte(digits[v&15])
	}
	return b.String()
}

func digest(s string) string {
	if s == "" {
		return "000000000000"
	}
	hash := sha256.Sum256([]byte(s))
	return hex.EncodeToString(hash[:6])
}

// ParsedJA4 retains the original input but exposes components only for a
// complete JA4. A partial or malformed suffix must never match a profile.
type ParsedJA4 struct {
	Raw, A, B, C, Proto, Version, SNI, ALPN string
	Ciphers, Extensions                     int
	Valid                                   bool
}

func ParseJA4(raw string) ParsedJA4 {
	invalid := ParsedJA4{Raw: raw}
	if len(raw) != 36 || raw[10] != '_' || raw[23] != '_' ||
		!strings.ContainsAny(raw[:1], "tqd") || !strings.ContainsAny(raw[3:4], "di") ||
		!alphanumeric(raw[8]) || !alphanumeric(raw[9]) {
		return invalid
	}
	switch raw[1:3] {
	case "00", "s2", "s3", "10", "11", "12", "13", "d1", "d2", "d3":
	default:
		return invalid
	}
	for i := 4; i < 8; i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return invalid
		}
	}
	for i := 11; i < len(raw); i++ {
		if i != 23 && strings.IndexByte(digits, raw[i]) < 0 {
			return invalid
		}
	}
	return ParsedJA4{
		Raw: raw, A: raw[:10], B: raw[11:23], C: raw[24:],
		Proto: raw[:1], Version: raw[1:3], SNI: raw[3:4], ALPN: raw[8:10],
		Ciphers:    int(raw[4]-'0')*10 + int(raw[5]-'0'),
		Extensions: int(raw[6]-'0')*10 + int(raw[7]-'0'),
		Valid:      true,
	}
}
