package shield

import (
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"

	"github.com/0xauditx/trailglass/internal/live"
)

type Proxy struct {
	edge      *Edge
	proxy     *httputil.ReverseProxy
	transport *http.Transport
}

func New(upstream string, cfg Config, c *live.Coordinator) (*Proxy, error) {
	u, err := url.Parse(upstream)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Fragment != "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, errors.New("invalid upstream")
	}
	e, err := NewEdge(cfg, c)
	if err != nil {
		return nil, err
	}
	t := &http.Transport{
		DialContext:       (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2: true, MaxIdleConns: 256, MaxIdleConnsPerHost: 64, MaxConnsPerHost: 512,
		IdleConnTimeout: 90 * time.Second, TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 30 * time.Second,
		ExpectContinueTimeout: time.Second, DisableCompression: true,
	}
	proxy := &httputil.ReverseProxy{Transport: t, FlushInterval: -1, ErrorLog: log.New(io.Discard, "", 0),
		Rewrite: func(p *httputil.ProxyRequest) {
			p.SetURL(u)
			p.SetXForwarded()
			stripPrivate(p.Out.Header)
		},
		ModifyResponse: e.observe,
		ErrorHandler:   func(w http.ResponseWriter, _ *http.Request, _ error) { http.Error(w, "bad gateway", 502) },
	}
	return &Proxy{e, proxy, t}, nil
}

func (p *Proxy) Close() { p.transport.CloseIdleConnections() }
func stripPrivate(h http.Header) {
	for name := range h {
		if strings.HasPrefix(strings.ToLower(name), "x-trailglass-") {
			delete(h, name)
		}
	}
	cookies := h.Values("Cookie")
	h.Del("Cookie")
	for _, line := range cookies {
		var kept []string
		for _, pair := range strings.Split(line, ";") {
			name, _, _ := strings.Cut(strings.TrimSpace(pair), "=")
			if name != "tg_pass" && name != "__Host-tg_pass" {
				kept = append(kept, pair)
			}
		}
		if len(kept) > 0 {
			h.Add("Cookie", strings.TrimSpace(strings.Join(kept, ";")))
		}
	}
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f, allowed := p.edge.Authorize(w, r, 429, false)
	if !allowed {
		return
	}
	facts := live.ResponseFacts{
		Tenant: f.Tenant, RequestID: f.RequestID, SessionRef: f.SessionRef, NetworkRef: f.NetworkRef, FingerprintRef: f.FingerprintRef(),
		ActorRef: f.ActorRef, Method: f.Method, RouteTemplate: f.RouteTemplate, RouteGroup: f.RouteGroup,
		ObjectID: f.ObjectID, WorkloadClass: f.WorkloadClass,
	}
	ctx := context.WithValue(r.Context(), responseKey{}, facts)
	p.proxy.ServeHTTP(w, r.WithContext(ctx))
}
