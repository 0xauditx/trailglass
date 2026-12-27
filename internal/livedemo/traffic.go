package livedemo

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const dashboard = `{"query":"{ dashboard { orders { id } } }"}`

type customer struct {
	ID      int    `json:"id"`
	Email   string `json:"email"`
	Phone   string `json:"phone"`
	Balance int    `json:"balance"`
}

type call struct {
	ua, jsonBody  string
	session, path string
	workload      string
	key, apiKey   string
	browser       bool
	proof         url.Values
	pass          *http.Cookie
}

type result struct {
	code   int
	header http.Header
	body   string
	gzip   bool
}

func (d *demo) request(ctx context.Context, c call) (result, error) {
	method := "GET"
	var body io.Reader
	if c.proof != nil {
		method = "POST"
		body = strings.NewReader(c.proof.Encode())
	} else if c.jsonBody != "" {
		method = "POST"
		body = strings.NewReader(c.jsonBody)
	}
	r, err := http.NewRequestWithContext(ctx, method, d.proxyURL+c.path, body)
	if err != nil {
		return result{}, err
	}
	if c.proof != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	} else if c.jsonBody != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	if c.ua != "" {
		r.Header.Set("User-Agent", c.ua)
	}
	if c.pass != nil {
		r.AddCookie(c.pass)
	}
	if c.key != "" {
		r.Header.Set("Authorization", "Bearer "+c.key)
	}
	if c.session != "" {
		r.Header.Set(sessionHeader, c.session)
	}
	if c.apiKey != "" {
		r.Header.Set("X-API-Key", c.apiKey)
		r.Header.Set("Accept", "application/json")
	}
	if c.browser {
		r.Header.Set("Accept", "text/html")
	}
	if c.workload != "" {
		r.Header.Set("X-Demo-Workload", c.workload)
	}
	// These are documentation-only metadata on requests to a loopback peer.
	exit := "192.0.2.10"
	switch c.session {
	case "Toolchain":
		exit = "198.51.100.77"
	case "Worker_1":
		exit = "198.51.100.20"
	case "Worker_2":
		exit = "203.0.113.30"
	case "Browser":
		r.Header.Set("User-Agent", "Mozilla/5.0 Firefox/123")
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		r.Header.Set("Accept-Language", "en")
	}
	r.Header.Set("X-Forwarded-For", exit)
	resp, err := d.client.Do(r)
	if err != nil {
		return result{}, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 16<<10+1))
	if err != nil {
		return result{}, err
	}
	if len(b) > 16<<10 {
		return result{}, errors.New("oversized demo response")
	}
	return result{resp.StatusCode, resp.Header, string(b), resp.Uncompressed}, nil
}

func (d *demo) expect(ctx context.Context, c call, code int, origin bool) (result, error) {
	got, err := d.request(ctx, c)
	if err != nil {
		return result{}, err
	}
	hit := got.header.Get("X-Demo-Origin") == "1"
	if got.code != code || hit != origin {
		return result{}, fmt.Errorf("%s %s returned HTTP %d, origin=%t (expected %d, origin=%t)", c.session, c.path, got.code, hit, code, origin)
	}
	if origin {
		d.expected.Add(1)
	}
	return got, nil
}

func (d *demo) get(ctx context.Context, session, path string, code int, origin bool) error {
	_, err := d.expect(ctx, call{session: session, path: path}, code, origin)
	return err
}

func honey(body string) string {
	_, key, found := strings.Cut(body, "ADMIN_API_KEY=")
	if !found || !strings.HasPrefix(key, "tg_hk_") {
		return ""
	}
	return strings.TrimSpace(key)
}

var office = []call{
	{session: "Office_1", path: products},
	{session: "Office_2", path: profile},
	{session: "CI", path: health, workload: "authorized_batch"},
	{session: "Assistant", path: products, workload: "authorized_ai"},
}

// Once controls are available, an operator may legitimately change outcomes.
// Continue measuring labeled disruptions without forcing enforce mode back on.
func (d *demo) traffic(ctx context.Context, done <-chan error) error {
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	background := append(office,
		call{session: "Dashboard", path: "/api/v1/customers?page=1&limit=10"},
		call{session: "Dashboard", path: "/graphql", jsonBody: dashboard},
	)
	for tick := 0; ; tick++ {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-done:
			return err
		case <-ticker.C:
		}
		res, err := d.request(ctx, background[tick%len(background)])
		if err != nil {
			return err
		}
		if res.code != 200 || res.header.Get("X-Demo-Origin") != "1" {
			d.disrupted.Add(1)
		}
		if tick%16 == 0 {
			// Keep checking the original target so the effect of a manual
			// unblock stays visible. Fresh replays use fresh demo sessions.
			if _, err := d.request(ctx, call{session: "Worker_2", path: profile}); err != nil {
				return err
			}
			suffix := fmt.Sprint(tick / 16)
			res, err := d.request(ctx, call{session: "Probe_" + suffix, path: "/.env"})
			if err != nil {
				return err
			}
			if key := honey(res.body); tick%64 == 48 && key != "" && res.header.Get("X-Demo-Origin") == "" {
				if _, err := d.request(ctx, call{session: "Relay_" + suffix, path: profile, key: key}); err != nil {
					return err
				}
			}
		}
		if tick%4 == 0 {
			path := fmt.Sprintf("%s%d", users, 1+tick/4%16)
			if _, err := d.request(ctx, call{session: "Browser_Preview", path: path}); err != nil {
				return err
			}
		}
	}
}

func (d *demo) issue(ctx context.Context, session string) (string, error) {
	r, err := d.expect(ctx, call{session: session, path: "/.env"}, 200, false)
	if err != nil {
		return "", err
	}
	key := honey(r.body)
	if key == "" || r.header.Get("Cache-Control") != "private, no-store" {
		return "", errors.New("missing synthetic no-store decoy")
	}
	return key, nil
}
