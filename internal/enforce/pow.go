package enforce

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/0xauditx/trailglass/internal/state"
)

const VerifyPath = "/__trailglass/pow/verify"
const challengeTTL = 2 * time.Minute
const PassTTL = 15 * time.Minute
const replayLimit = 65536

type NonceConsumer interface {
	Consume(ctx context.Context, tenant, nonce string, expiresAt time.Time) (bool, error)
}

type PoW struct {
	keys       [][]byte
	nonces     NonceConsumer
	key        []byte
	difficulty int
	mu         sync.Mutex
	used       *state.Cache[struct{}]
}

func NewPoW(key []byte, difficulty int) (*PoW, error) {
	return NewPoWWithStore(key, nil, difficulty, nil)
}

func NewPoWWithStore(key []byte, prevKeys [][]byte, difficulty int, nonces NonceConsumer) (*PoW, error) {
	keys := make([][]byte, 0, 1+len(prevKeys))
	for _, key := range append([][]byte{key}, prevKeys...) {
		if len(key) < 32 {
			return nil, errors.New("short proof key")
		}
		keys = append(keys, append([]byte(nil), key...))
	}
	if difficulty == 0 {
		difficulty = 16
	}
	return &PoW{key: keys[0], keys: keys, nonces: nonces, difficulty: min(22, max(12, difficulty)),
		used: state.NewCache(replayLimit, 1, func(state.Key, struct{}, state.Removal) {})}, nil
}

func proofMAC(key []byte, s string) string {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(s))
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}

func (p *PoW) scope(tenant, key string) string {
	return proofScope(p.key, tenant, key)
}
func proofScope(secret []byte, tenant, key string) string {
	return proofMAC(secret, "scope."+strconv.Itoa(len(tenant))+"."+tenant+key)
}

func (p *PoW) sign(fields ...string) string {
	s := strings.Join(fields, ".")
	return s + "." + proofMAC(p.key, s)
}

func expiry(ttl time.Duration) string { return strconv.FormatInt(time.Now().Add(ttl).UnixMilli(), 10) }
func (p *PoW) Issue(tenant, key string) string {
	return p.sign("tgpow1", expiry(challengeTTL), strconv.Itoa(p.difficulty), p.scope(tenant, key), rand.Text())
}

func (p *PoW) valid(token, version, tenant, key string, n, scopeIndex int) ([]string, time.Time, bool) {
	if len(token) > 256 {
		return nil, time.Time{}, false
	}
	f := strings.Split(token, ".")
	if len(f) != n || f[0] != version {
		return nil, time.Time{}, false
	}
	ms, err := strconv.ParseInt(f[1], 10, 64)
	exp := time.UnixMilli(ms)
	if err == nil && time.Now().Before(exp) {
		payload := strings.Join(f[:n-1], ".")
		for _, secret := range p.keys {
			if hmac.Equal([]byte(f[n-1]), []byte(proofMAC(secret, payload))) && f[scopeIndex] == proofScope(secret, tenant, key) {
				return f, exp, true
			}
		}
	}
	return nil, time.Time{}, false
}

// Verify spends the token atomically, even when multiple solutions exist.
// Refuse admission on saturation rather than reopening a replay window.
func (p *PoW) Verify(tenant, key, token, solution string) bool {
	if key == "" || tenant == "" || len(solution) == 0 || len(solution) > 64 {
		return false
	}
	f, exp, ok := p.valid(token, "tgpow1", tenant, key, 6, 3)
	if !ok || f[2] != strconv.Itoa(p.difficulty) {
		return false
	}
	sum := sha256.Sum256([]byte(token + "." + solution))
	if binary.BigEndian.Uint32(sum[:])>>(32-p.difficulty) != 0 {
		return false
	}
	if p.nonces != nil {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		spent, err := p.nonces.Consume(ctx, tenant, f[4], exp)
		return err == nil && spent
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	p.used.Advance(now)
	k := state.Key{Tenant: tenant, ID: f[4]}
	if _, spent := p.used.Get(k); spent || p.used.Len() >= replayLimit || !now.Before(exp) {
		return false
	}
	return p.used.Put(k, struct{}{}, exp)
}

func cookieName(r *http.Request, secureOrigin bool) string {
	if r.TLS != nil || secureOrigin {
		return "__Host-tg_pass"
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil && net.ParseIP(host).IsLoopback() {
		return "tg_pass"
	}
	return ""
}

func (p *PoW) Passed(r *http.Request, tenant, key string, secureOrigin bool) bool {
	name := cookieName(r, secureOrigin)
	if name == "" {
		return false
	}
	c, err := r.Cookie(name)
	if err != nil {
		return false
	}
	_, _, ok := p.valid(c.Value, "tgpass1", tenant, key, 4, 2)
	return ok
}

func (p *PoW) Solve(w http.ResponseWriter, r *http.Request, tenant, key string, secureOrigin bool) bool {
	w.Header().Set("Cache-Control", "private, no-store")
	if r.Method != http.MethodPost {
		w.WriteHeader(405)
		return false
	}
	name := cookieName(r, secureOrigin)
	r.Body = http.MaxBytesReader(w, r.Body, 2048)
	if name == "" || r.ParseForm() != nil || !p.Verify(tenant, key, r.PostForm.Get("token"), r.PostForm.Get("solution")) {
		w.WriteHeader(403)
		return false
	}
	http.SetCookie(w, &http.Cookie{Name: name, Value: p.sign("tgpass1", expiry(PassTTL), p.scope(tenant, key)), Path: "/", Secure: name == "__Host-tg_pass", HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: int(PassTTL.Seconds())})
	// Accept origin-relative paths only. Reject slash/backslash authority forms.
	target := r.PostForm.Get("return")
	if !strings.HasPrefix(target, "/") || strings.HasPrefix(target, "//") || strings.ContainsAny(target, "\\\r\n\t") {
		target = "/"
	}
	w.Header().Set("Location", target)
	w.WriteHeader(http.StatusSeeOther)
	return true
}

func (p *PoW) Challenge(w http.ResponseWriter, r *http.Request, tenant, key string, status int) {
	token := p.Issue(tenant, key)
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Trailglass-Challenge", token)
	if r.Method == "GET" && strings.Contains(r.Header.Get("Accept"), "text/html") {
		nonce := rand.Text()
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'nonce-"+nonce+"'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(status)
		// Only server-generated base64url / decimal values enter this document.
		w.Write([]byte(`<!doctype html><meta charset=utf-8><title>Browser check</title>
<p id="message">Checking your browser…</p>
<form method="post" action="` + VerifyPath + `"><input type=hidden name=token value="` + token + `"><input type=hidden name=solution><input type=hidden name=return></form>
<script nonce="` + nonce + `">
(async()=>{
 const f=document.forms[0], t=f.elements.token.value, bits=Number(t.split('.')[2]), enc=new TextEncoder();
 for(let i=0;i<2**26;i+=32){
  const hashes=await Promise.all(Array.from({length:32},(_,j)=>crypto.subtle.digest('SHA-256',enc.encode(t+'.'+(i+j)))));
  const j=hashes.findIndex(h=>(new DataView(h).getUint32(0) >>> (32-bits))===0);
  if(j>=0){ f.elements.solution.value=i+j; f.elements.return.value=location.pathname+location.search; f.submit(); return; }
 }
 throw Error();
})().catch(()=>document.getElementById('message').textContent='Check failed. Reload over HTTPS to try again.');
</script>`))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]any{"token": token, "difficulty": p.difficulty, "verify": VerifyPath, "algorithm": "SHA-256(token + '.' + solution)", "method": "POST", "encoding": "application/x-www-form-urlencoded"})
}
