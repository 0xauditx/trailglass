// Package marker mints tenant- and purpose-bound opaque correlation tokens.
// Verification authenticates the token but does not authorize any action.
package marker

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	ActiveKeyID  string            `json:"-"`
	SigningKeys  map[string][]byte `json:"-"`
	ReferenceKey []byte            `json:"-"`
}

func (Config) String() string     { return "[redacted marker keys]" }
func (c Config) GoString() string { return c.String() }

type Service struct{ keys Config }

func (Service) String() string     { return "[redacted marker service]" }
func (s Service) GoString() string { return s.String() }

// Token requires an explicit Raw call at the transport boundary.
type Token struct{ raw string }

func (Token) String() string     { return "[redacted marker]" }
func (t Token) GoString() string { return t.String() }
func (t Token) Raw() string      { return t.raw }

var (
	ErrInvalid = errors.New("invalid marker")
	ErrExpired = errors.New("expired marker")
	id         = regexp.MustCompile(`^[A-Za-z0-9_-]{1,96}$`)
	encoding   = base64.RawURLEncoding.Strict()
)

func New(c Config) (*Service, error) {
	if len(c.ReferenceKey) < 32 || c.SigningKeys[c.ActiveKeyID] == nil {
		return nil, errors.New("invalid marker key configuration")
	}
	keys := make(map[string][]byte, len(c.SigningKeys))
	for k, v := range c.SigningKeys {
		if !id.MatchString(k) || len(v) < 32 || hmac.Equal(v, c.ReferenceKey) {
			return nil, errors.New("invalid or reused marker key")
		}
		keys[k] = append([]byte(nil), v...)
	}
	return &Service{Config{c.ActiveKeyID, keys, append([]byte(nil), c.ReferenceKey...)}}, nil
}

func mac(key []byte, fields ...string) []byte {
	h := hmac.New(sha256.New, key)
	for _, s := range fields {
		h.Write(binary.BigEndian.AppendUint64(nil, uint64(len(s))))
		h.Write([]byte(s))
	}
	return h.Sum(nil)
}

func (s *Service) Mint(tenant, purpose string, ttl time.Duration, now time.Time) (Token, error) {
	exp := now.Add(ttl).UnixMilli()
	if s.keys.ActiveKeyID == "" || !id.MatchString(tenant) || !id.MatchString(purpose) || ttl < time.Millisecond || now.UnixMilli() < 0 || exp <= now.UnixMilli() {
		return Token{}, ErrInvalid
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return Token{}, err
	}
	k := s.keys.ActiveKeyID
	expiry, r := strconv.FormatInt(exp, 10), encoding.EncodeToString(nonce[:])
	sig := mac(s.keys.SigningKeys[k], "tg1", k, expiry, tenant, purpose, r)
	return Token{strings.Join([]string{"tg1", k, expiry, r, encoding.EncodeToString(sig)}, ".")}, nil
}

// Verify returns an authenticated Token suitable for Reference.
func (s *Service) Verify(raw, expectedTenant, expectedPurpose string, now time.Time) (Token, error) {
	if len(raw) > 187 || !id.MatchString(expectedTenant) || !id.MatchString(expectedPurpose) || now.UnixMilli() < 0 {
		return Token{}, ErrInvalid
	}
	p := strings.Split(raw, ".")
	if len(p) != 5 || p[0] != "tg1" || len(p[3]) != 22 || len(p[4]) != 43 {
		return Token{}, ErrInvalid
	}
	key, ok := s.keys.SigningKeys[p[1]]
	exp, err := strconv.ParseInt(p[2], 10, 64)
	if !ok || err != nil || exp <= 0 || strconv.FormatInt(exp, 10) != p[2] {
		return Token{}, ErrInvalid
	}
	if _, err = encoding.DecodeString(p[3]); err != nil {
		return Token{}, ErrInvalid
	}
	sig, err := encoding.DecodeString(p[4])
	if err != nil || !hmac.Equal(sig, mac(key, p[0], p[1], p[2], expectedTenant, expectedPurpose, p[3])) {
		return Token{}, ErrInvalid
	}
	if now.UnixMilli() >= exp {
		return Token{}, ErrExpired
	}
	return Token{raw}, nil
}

// Reference is stable across signing key rotations if ReferenceKey is retained.
func (s *Service) Reference(t Token) string {
	if t.raw == "" || len(s.keys.ReferenceKey) == 0 {
		return ""
	}
	return "mr_" + encoding.EncodeToString(mac(s.keys.ReferenceKey, "reference", t.raw))
}
