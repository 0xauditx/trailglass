package marker

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestMarker(t *testing.T) {
	c := Config{"k1", map[string][]byte{"k1": bytes.Repeat([]byte{1}, 32)}, bytes.Repeat([]byte{2}, 32)}
	s, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(100, 0)
	tok, err := s.Mint("abc", "de", time.Minute, now)
	if err != nil {
		t.Fatal(err)
	}
	raw := tok.Raw()
	second, _ := s.Mint("abc", "de", time.Minute, now)
	if !strings.HasPrefix(raw, "tg1.k1.160000.") || tok == second {
		t.Fatal("format or randomness")
	}
	c.ActiveKeyID = "k2"
	c.SigningKeys["k2"] = bytes.Repeat([]byte{3}, 32)
	next, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	got, err := next.Verify(raw, "abc", "de", now)
	if err != nil || got != tok {
		t.Fatal(err)
	}
	ref := s.Reference(tok)
	if ref != next.Reference(got) || !id.MatchString(ref) || ref == raw || ref == s.Reference(second) {
		t.Fatal("reference")
	}
	delete(c.SigningKeys, "k1")
	rotated, _ := New(c)
	if _, err := rotated.Verify(raw, "abc", "de", now); err == nil {
		t.Fatal("retired key")
	}
	if _, err := s.Verify(raw, "abc", "de", now.Add(time.Minute)); err != ErrExpired {
		t.Fatal(err)
	}
	for _, pair := range [][2]string{{"a", "de"}, {"abc", "d"}, {"ab", "cde"}} {
		if _, err := s.Verify(raw, pair[0], pair[1], now); err == nil {
			t.Fatal("context")
		}
	}
	for i := range raw {
		b := []byte(raw)
		b[i] ^= 1
		for _, input := range []string{string(b), raw[:i]} {
			if _, err := next.Verify(input, "abc", "de", now); err == nil {
				t.Fatal("tamper or truncation", i)
			}
		}
	}
	if strings.Contains(fmt.Sprintf("%s %v %+v %#v %q", tok, tok, tok, tok, tok), raw) {
		t.Fatal("redaction")
	}
	c.ReferenceKey = c.SigningKeys["k2"]
	if _, err := New(c); err == nil {
		t.Fatal("key reuse")
	}
	if _, err := New(Config{}); err == nil {
		t.Fatal("empty config")
	}
	if _, err := s.Mint("abc", "de", 0, now); err == nil {
		t.Fatal("zero ttl")
	}
}

func TestKeyIsolation(t *testing.T) {
	now := time.Unix(100, 0)
	c := Config{"active", map[string][]byte{"active": bytes.Repeat([]byte{1}, 32)}, bytes.Repeat([]byte{2}, 32)}
	s, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	token, err := s.Mint("tenant", "flow", time.Minute, now)
	if err != nil {
		t.Fatal(err)
	}
	first := s.Reference(token)
	c.ReferenceKey[0]++
	other, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	c.SigningKeys["active"][0]++
	if _, err = s.Verify(token.Raw(), "tenant", "flow", now); err != nil {
		t.Fatal("mutable signing keys")
	}
	if first != s.Reference(token) || first == other.Reference(token) {
		t.Fatal("reference key isolation")
	}
	var uninitialized Service
	if _, err = uninitialized.Mint("tenant", "flow", time.Minute, now); err == nil || uninitialized.Reference(token) != "" {
		t.Fatal("uninitialized signer")
	}
}
