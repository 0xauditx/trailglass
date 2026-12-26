package enforce

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/0xauditx/trailglass/internal/rules"
	"github.com/0xauditx/trailglass/pkg/marker"
)

var DefaultDecoyPaths = []string{"/.env", "/.git/config", "/api/v1/internal/admin-keys", "/api/v1/mcp/tools", "/swagger-internal.json"}

const honeyPrefix = "tg_hk_"

type DecoyRoute = rules.Decoy

type Decoy struct {
	service *marker.Service
	paths   map[string][]DecoyRoute
}

func NewDecoy(paths []string, signing, reference []byte) (*Decoy, error) {
	routes := make([]DecoyRoute, 0, len(paths))
	for _, p := range paths {
		routes = append(routes, DecoyRoute{Path: p})
	}
	return NewDecoyWithRules("hk", map[string][]byte{"hk": signing}, reference, routes)
}

func NewDecoyWithRules(activeKeyID string, signingKeys map[string][]byte, reference []byte, routes []DecoyRoute) (*Decoy, error) {
	s, err := marker.New(marker.Config{ActiveKeyID: activeKeyID, SigningKeys: signingKeys, ReferenceKey: reference})
	if err != nil {
		return nil, err
	}
	d := &Decoy{s, map[string][]DecoyRoute{}}
	for _, route := range routes {
		p := path.Clean(route.Path)
		if (p != route.Path && (len(route.Methods) == 0 || p+"/" != route.Path)) || p == VerifyPath || !strings.HasPrefix(p, "/") || strings.ContainsAny(route.Path, "?#\r\n") {
			return nil, marker.ErrInvalid
		}
		route.Methods = slices.Clone(route.Methods)
		d.paths[p] = append(d.paths[p], route)
	}
	return d, nil
}

func (d *Decoy) Registered(path string) bool { return len(d.paths[path]) != 0 }

func (d *Decoy) Match(method, cleanPath string) (bool, bool, DecoyRoute) {
	for _, r := range d.paths[cleanPath] {
		if len(r.Methods) == 0 || slices.Contains(r.Methods, method) {
			r.Methods = slices.Clone(r.Methods)
			return true, r.SimulatedWrite, r
		}
	}
	return false, false, DecoyRoute{}
}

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

func (h Honey) WriteRoute(w http.ResponseWriter, route DecoyRoute, external bool) {
	status := http.StatusOK
	if route.SimulatedWrite {
		status = http.StatusCreated
	}
	if external {
		status = http.StatusForbidden
	}
	if !route.SimulatedWrite {
		p := route.Path
		switch route.TemplateKind {
		case "env":
			p = "/.env"
		case "git_config":
			p = "/.git/config"
		}
		h.WriteStatus(w, p, status)
		return
	}
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	id := "tok_" + rand.Text()
	if route.TemplateKind == "user_created" {
		id = "usr_" + rand.Text()
	}
	json.NewEncoder(w).Encode(map[string]string{"id": id, "api_key": honeyPrefix + h.token.Raw(), "status": "active", "expires_at": h.ExpiresAt.UTC().Format(time.RFC3339)})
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
