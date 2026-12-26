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
	"strconv"
	"strings"
	"time"

	"github.com/0xauditx/trailglass/internal/live"
	"github.com/0xauditx/trailglass/internal/rules"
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
			if !cfg.DisableAcceptEncodingNormalization && (p.In.Method == http.MethodGet || p.In.Method == http.MethodPost) && p.Out.Header.Get("Upgrade") == "" {
				normalizeAcceptEncoding(p.Out.Header)
			}
		},
		ModifyResponse: e.observe,
		ErrorHandler: func(w http.ResponseWriter, req *http.Request, _ error) {
			if ticket, ok := req.Context().Value(responseKey{}).(responseTicket); ok && ticket.facts.ReservedCost > 0 {
				c.ObserveWithRules(ticket.facts, ticket.pack)
			}
			http.Error(w, "bad gateway", 502)
		},
	}
	return &Proxy{e, proxy, t}, nil
}

func (p *Proxy) SetRules(s *rules.Snapshot) bool { return p.edge.SetRules(s) }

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
	pack := p.edge.active.Load()
	f, allowed := p.edge.authorize(w, r, 429, false, pack)
	if !allowed {
		return
	}
	ctx := context.WithValue(r.Context(), responseKey{}, responseTicket{f.Response(), pack.snapshot})
	p.proxy.ServeHTTP(w, r.WithContext(ctx))
}

// Explicit weights take precedence over the wildcard. The transport has
// automatic compression disabled, so the negotiated bytes reach the client.
func normalizeAcceptEncoding(h http.Header) {
	var unsupported, gzipSet, gzipOK, wildcardSet, wildcardOK, identitySet, identityOK bool
	for _, line := range h.Values("Accept-Encoding") {
		for item := range strings.SplitSeq(line, ",") {
			name, params, hasParams := strings.Cut(item, ";")
			accepted := true
			if hasParams {
				key, value, _ := strings.Cut(params, "=")
				q, err := strconv.ParseFloat(strings.TrimSpace(value), 64)
				accepted = strings.EqualFold(strings.TrimSpace(key), "q") && err == nil && q > 0 && q <= 1
			}
			switch strings.ToLower(strings.TrimSpace(name)) {
			case "":
			case "gzip":
				gzipSet, gzipOK = true, accepted
			case "identity":
				identitySet, identityOK = true, accepted
			case "*":
				wildcardSet, wildcardOK = true, accepted
				unsupported = true
			default:
				unsupported = true
			}
		}
	}
	if !unsupported {
		return
	}
	if gzipOK || !gzipSet && wildcardOK {
		h.Set("Accept-Encoding", "gzip")
	} else if identityOK || !identitySet && (!wildcardSet || wildcardOK) {
		h.Set("Accept-Encoding", "identity")
	}
	// If the client forbids both representations, preserve its negotiation.
}
