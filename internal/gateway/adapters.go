// Package gateway exposes shield decisions as HTTP authorization subrequests.
package gateway

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/0xauditx/trailglass/internal/shield"
)

func supported(adapter string) bool {
	return adapter == "envoy" || adapter == "nginx" || adapter == "traefik"
}

// A gateway must overwrite the original-target headers at its trust boundary.
// Ignore all forwarded metadata from direct, untrusted peers.
func (s *Server) adapt(r *http.Request) (*http.Request, int, bool) {
	adapter := s.adapter
	suffix := strings.TrimPrefix(r.URL.Path, "/v1/authorize")
	if suffix != "" {
		if !strings.HasPrefix(suffix, "/") {
			return nil, 0, false
		}
		adapter, _, _ = strings.Cut(suffix[1:], "/")
	} else if name := r.Header.Get("X-Trailglass-Adapter"); name != "" {
		adapter = name
	}
	if !supported(adapter) {
		return nil, 0, false
	}
	status := 429
	if adapter == "nginx" {
		status = 403
	}
	req := r.Clone(r.Context())
	uri := "/"
	if s.edge.Trusted(shield.Peer(r)) {
		method := r.Header.Get("X-Forwarded-Method")
		original := r.Header.Get("X-Forwarded-Uri")
		switch adapter {
		case "nginx":
			if v := r.Header.Get("X-Original-URI"); v != "" {
				original = v
			}
			if v := r.Header.Get("X-Original-Method"); v != "" {
				method = v
			}
		case "envoy":
			if v := r.Header.Get("X-Envoy-Original-Path"); v != "" {
				original = v
			}
		}
		if method != "" {
			switch method {
			case "GET", "POST", "HEAD", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE", "CONNECT":
				req.Method = method
			default:
				return nil, 0, false
			}
		}
		if original != "" {
			uri = original
		} else if trailing, ok := strings.CutPrefix(suffix, "/"+adapter+"/"); ok {
			uri = "/" + trailing
		}
	}
	u, err := url.ParseRequestURI(uri)
	if err != nil || !strings.HasPrefix(uri, "/") || u.Host != "" {
		return nil, 0, false
	}
	if u.RawQuery == "" && s.edge.Trusted(shield.Peer(r)) && adapter == "envoy" && strings.HasPrefix(suffix, "/envoy/") {
		u.RawQuery = r.URL.RawQuery
	}
	req.URL = u
	return req, status, true
}
