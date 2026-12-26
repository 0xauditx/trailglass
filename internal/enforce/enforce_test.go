package enforce

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/0xauditx/trailglass/internal/state"
)

func TestMatrix(t *testing.T) {
	for reason, want := range map[string]Action{Progression: ActionChallenge, "marker_observed": ActionAllow, Violation: ActionBlock, Sweep: ActionChallenge, DeniedSweep: ActionBlock, HoneyRoute: ActionDecoyIsolate, HoneySubmit: ActionBlock, Mismatch: ActionAllow} {
		for _, mode := range []Mode{ModeShadow, ModeChallenge, ModeEnforce} {
			action, would := Resolve(mode, reason, true, false)
			active := want
			if mode == ModeShadow || mode == ModeChallenge && want == ActionBlock {
				active = ActionAllow
			}
			if would != want || action != active {
				t.Fatal(reason, mode, action, would)
			}
		}
	}
}

func TestTableAudit(t *testing.T) {
	b := NewBlocks(1)
	k := Target{"tenant", Session, "s"}
	other := Target{"other", Session, "s"}
	if !b.Add(k, time.Hour) || !b.IsBlocked(k) || b.Add(other, time.Hour) || b.IsBlocked(other) || !b.AddAllowlist(other, time.Hour) || b.IsAllowlisted(k) {
		t.Fatal("tenant isolation")
	}
	b.RemoveAllowlist(other)
	b.Remove(k)
	if b.IsAllowlisted(other) || b.IsBlocked(k) || !b.Add(k, time.Millisecond) {
		t.Fatal("removal")
	}
	time.Sleep(3 * time.Millisecond)
	if b.IsBlocked(k) || len(b.List()) > 0 {
		t.Fatal("TTL")
	}
	b.Sweep(time.Now())
	if !b.Add(other, time.Minute) {
		t.Fatal("capacity")
	}
	a := NewAudit(2)
	d := DecisionRecord{ReasonCodes: []string{"ok"}}
	for _, id := range []string{"1", "2", "3"} {
		d.DecisionID = id
		a.Add(d)
	}
	d.ReasonCodes[0] = "mutated"
	v := a.List()
	if v[0].ReasonCodes[0] != "ok" || v[0].DecisionID != "2" || v[1].DecisionID != "3" {
		t.Fatal(v)
	}
	v[0].ReasonCodes[0] = "external"
	if a.List()[0].ReasonCodes[0] != "ok" {
		t.Fatal("alias")
	}
}

func proof(token string, bits int) string {
	for i := 0; ; i++ {
		s := strconv.Itoa(i)
		sum := sha256.Sum256([]byte(token + "." + s))
		if binary.BigEndian.Uint32(sum[:])>>(32-bits) == 0 {
			return s
		}
	}
}

func TestProof(t *testing.T) {
	key := make([]byte, 32)
	for input, expected := range map[int]int{0: 16, -1: 12, 100: 22} {
		p, err := NewPoW(key, input)
		if err != nil || p.difficulty != expected {
			t.Fatal(input)
		}
	}
	p, _ := NewPoW(key, 12)
	token := p.Issue("tenant", "scope")
	s := proof(token, 12)
	if p.Verify("other", "scope", token, s) || p.Verify("tenant", "other", token, s) || p.Verify("tenant", "scope", token+"x", s) {
		t.Fatal("binding")
	}
	var count atomic.Int32
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if p.Verify("tenant", "scope", token, s) {
				count.Add(1)
			}
		}()
	}
	wg.Wait()
	if count.Load() != 1 {
		t.Fatal("replay")
	}
	expired := p.sign("tgpow1", "100", "12", p.scope("tenant", "scope"), "x")
	if p.Verify("tenant", "scope", expired, proof(expired, 12)) {
		t.Fatal("expired")
	}
	r := httptest.NewRequest("GET", "https://example.test/", nil)
	r.Header.Set("Accept", "text/html")
	w := httptest.NewRecorder()
	p.Challenge(w, r, "t", "s", 429)
	if w.Code != 429 || !strings.Contains(w.Body.String(), "crypto.subtle.digest") || w.Header().Get("Content-Security-Policy") == "" {
		t.Fatal("challenge")
	}
}

func TestHoney(t *testing.T) {
	d, err := NewDecoy(DefaultDecoyPaths, make([]byte, 32), bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	h, err := d.Mint("tenant")
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range DefaultDecoyPaths {
		w := httptest.NewRecorder()
		h.WriteStatus(w, path, 200)
		if !d.Registered(path) || !strings.Contains(w.Body.String(), honeyPrefix) || w.Header().Get("Cache-Control") != "private, no-store" {
			t.Fatal(path)
		}
	}
	for _, header := range []string{"Authorization", "X-API-Key", "X-Trailglass-Honey"} {
		r := httptest.NewRequest("GET", "/", nil)
		raw := honeyPrefix + h.token.Raw()
		v := raw
		if header == "Authorization" {
			v = "Bearer " + v
		}
		r.Header.Set(header, v)
		if ExtractHoneyKey(r) != raw {
			t.Fatal(header)
		}
		if _, ok := d.Verify(r, "other"); ok {
			t.Fatal("cross tenant")
		}
		r.Header.Add("Authorization", "Bearer tg_hk_invalid")
		if ref, ok := d.Verify(r, "tenant"); !ok || ref != h.Ref {
			t.Fatal("verification")
		}
	}
}

func FuzzVerifyPoW(f *testing.F) {
	p, _ := NewPoW(make([]byte, 32), 12)
	seed := p.sign("tgpow1", "4102444800000", "12", p.scope("t", "s"), "fixednonce")
	f.Add(seed, "0")
	f.Add("tgpow1.", "0")
	f.Fuzz(func(t *testing.T, raw, solution string) {
		if p.Verify("t", "s", raw, solution) && p.Verify("t", "s", raw, solution) {
			t.Fatal("replay")
		}
	})
}

func BenchmarkVerifyPoW(b *testing.B) {
	p, _ := NewPoW(make([]byte, 32), 16)
	token := p.Issue("t", "s")
	answer := proof(token, 16)
	nonce := strings.Split(token, ".")[4]
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !p.Verify("t", "s", token, answer) {
			b.Fatal("verification failed")
		}
		// Keep benchmarking the successful spend path, including reset overhead.
		p.used.Delete(state.Key{Tenant: "t", ID: nonce})
	}
}

func TestSecurePass(t *testing.T) {
	p, _ := NewPoW(make([]byte, 32), 12)
	for _, forwarded := range []bool{false, true} {
		token := p.Issue("tenant", "session")
		form := url.Values{"token": {token}, "solution": {proof(token, 12)}, "return": {"//example.test/"}}
		endpoint := "https://example.test" + VerifyPath
		if forwarded {
			endpoint = VerifyPath
		}
		r := httptest.NewRequest("POST", endpoint, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		if !p.Solve(w, r, "tenant", "session", forwarded) || w.Header().Get("Location") != "/" {
			t.Fatal("invalid proof or redirect")
		}
		cookie := w.Result().Cookies()[0]
		if !cookie.Secure || !cookie.HttpOnly || cookie.Name != "__Host-tg_pass" || cookie.Path != "/" || cookie.Domain != "" {
			t.Fatal("cookie attributes")
		}
		r.AddCookie(cookie)
		if !p.Passed(r, "tenant", "session", forwarded) || p.Passed(r, "other", "session", forwarded) || p.Passed(r, "tenant", "other", forwarded) {
			t.Fatal("pass scope")
		}
	}
}
