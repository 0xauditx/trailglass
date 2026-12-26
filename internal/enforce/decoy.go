package enforce

import (
	"encoding/json"
	"fmt"
	"net/http"
	"path"
	"strings"
	"time"

	"github.com/0xauditx/trailglass/pkg/marker"
)

var DefaultDecoyPaths = []string{"/.env", "/.git/config", "/api/v1/internal/admin-keys", "/api/v1/mcp/tools", "/swagger-internal.json"}

const honeyPrefix = "tg_hk_"

type Decoy struct {
	service *marker.Service
	paths   map[string]bool
}

func NewDecoy(paths []string, signing, reference []byte) (*Decoy, error) {
	s, err := marker.New(marker.Config{ActiveKeyID: "hk", SigningKeys: map[string][]byte{"hk": signing}, ReferenceKey: reference})
	if err != nil {
		return nil, err
	}
	d := &Decoy{s, map[string]bool{}}
	for _, route := range paths {
		if path.Clean(route) != route || route == VerifyPath || !strings.HasPrefix(route, "/") || strings.ContainsAny(route, "?#\r\n") {
			return nil, marker.ErrInvalid
		}
		d.paths[route] = true
	}
	return d, nil
}

func (d *Decoy) Registered(path string) bool { return d.paths[path] }

type Honey struct {
	token     marker.Token
	Ref       string
	ExpiresAt time.Time
}

func (d *Decoy) Mint(tenant string) (Honey, error) {
	now := time.Now()
	const ttl = 15 * time.Minute
	t, err := d.service.Mint(tenant, "honey_key", ttl, now)
	if err != nil {
		return Honey{}, err
	}
	return Honey{t, d.service.Reference(t), now.Add(ttl)}, nil
}

func (h Honey) WriteStatus(w http.ResponseWriter, path string, status int) {
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	value := honeyPrefix + h.token.Raw()
	if path == "/.env" || path == "/.git/config" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(status)
		if path == "/.env" {
			fmt.Fprintf(w, "APP_ENV=staging\nADMIN_API_KEY=%s\n", value)
		} else {
			fmt.Fprintf(w, "[core]\n\tbare = false\n[api]\n\tkey = %s\n", value)
		}
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]string{"environment": "staging", "api_key": value, "expires_at": h.ExpiresAt.UTC().Format(time.RFC3339)})
}

func scanHoney(r *http.Request, accept func(string) bool) string {
	for _, name := range []string{"Authorization", "X-API-Key", "X-Trailglass-Honey"} {
		for _, v := range r.Header.Values(name) {
			if name == "Authorization" {
				scheme, rest, ok := strings.Cut(v, " ")
				if !ok || !strings.EqualFold(scheme, "Bearer") {
					continue
				}
				v = rest
			}
			v = strings.TrimSpace(v)
			if len(v) <= 193 && strings.HasPrefix(v, honeyPrefix) && accept(v) {
				return v
			}
		}
	}
	return ""
}

func ExtractHoneyKey(r *http.Request) string { return scanHoney(r, func(string) bool { return true }) }
func (d *Decoy) Verify(r *http.Request, tenant string) (string, bool) {
	var ref string
	scanHoney(r, func(raw string) bool {
		t, err := d.service.Verify(strings.TrimPrefix(raw, honeyPrefix), tenant, "honey_key", time.Now())
		if err != nil {
			return false
		}
		ref = d.service.Reference(t)
		return true
	})
	return ref, ref != ""
}
