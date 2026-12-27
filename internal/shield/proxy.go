package shield

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/0xauditx/trailglass/internal/live"
	"github.com/0xauditx/trailglass/internal/rules"
)

type Proxy struct {
	edge      *Edge
	proxy     *httputil.ReverseProxy
	transport *http.Transport
}

// UpstreamTLSConfig supplies the same trust roots and client identity to the
// proxy and to doctor. A private bundle replaces the system trust roots.
func (cfg Config) UpstreamTLSConfig() (*tls.Config, error) {
	if (cfg.UpstreamTLSCert == "") != (cfg.UpstreamTLSKey == "") {
		return nil, errors.New("upstream client certificate and key must be configured together")
	}
	tc := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.UpstreamCAFile != "" {
		f, err := os.Open(cfg.UpstreamCAFile)
		if err != nil {
			return nil, errors.New("cannot open upstream CA file")
		}
		defer f.Close()
		const limit = 1 << 20
		data, err := io.ReadAll(io.LimitReader(f, limit+1))
		tc.RootCAs = x509.NewCertPool()
		if err != nil || len(data) > limit || !tc.RootCAs.AppendCertsFromPEM(data) {
			return nil, errors.New("invalid upstream CA file")
		}
	}
	if cfg.UpstreamTLSCert != "" {
		pair, err := tls.LoadX509KeyPair(cfg.UpstreamTLSCert, cfg.UpstreamTLSKey)
		if err != nil {
			return nil, errors.New("invalid upstream client certificate or key")
		}
		tc.Certificates = []tls.Certificate{pair}
	}
	return tc, nil
}

func classifyUpstreamError(err error) string {
	var dns *net.DNSError
	var network net.Error
	var op *net.OpError
	var verify *tls.CertificateVerificationError
	var record tls.RecordHeaderError
	var alert tls.AlertError
	var unknown x509.UnknownAuthorityError
	var invalid x509.CertificateInvalidError
	var hostname x509.HostnameError
	switch {
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &network) && network.Timeout():
		return "timeout"
	case errors.As(err, &dns):
		return "dns"
	case errors.As(err, &verify), errors.As(err, &record), errors.As(err, &alert),
		errors.As(err, &unknown), errors.As(err, &invalid), errors.As(err, &hostname):
		return "tls"
	case errors.As(err, &op) && op.Op == "dial", errors.Is(err, syscall.ECONNREFUSED),
		errors.Is(err, syscall.ECONNRESET), errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.EHOSTUNREACH):
		return "connect"
	}
	// crypto/tls also returns unexported handshake errors and remote alerts.
	for ; err != nil; err = errors.Unwrap(err) {
		if strings.HasPrefix(err.Error(), "tls: ") {
			return "tls"
		}
	}
	return "other"
}

func New(upstream string, cfg Config, c *live.Coordinator) (*Proxy, error) {
	u, err := url.Parse(upstream)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Fragment != "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, errors.New("invalid upstream")
	}
	if u.Scheme != "https" && (cfg.UpstreamCAFile != "" || cfg.UpstreamTLSCert != "" || cfg.UpstreamTLSKey != "") {
		return nil, errors.New("upstream TLS files require HTTPS")
	}
	tc, err := cfg.UpstreamTLSConfig()
	if err != nil {
		return nil, err
	}
	e, err := NewEdge(cfg, c)
	if err != nil {
		return nil, err
	}
	t := &http.Transport{
		TLSClientConfig:   tc,
		DialContext:       (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2: true, MaxIdleConns: 256, MaxIdleConnsPerHost: 64, MaxConnsPerHost: 512,
		IdleConnTimeout: 90 * time.Second, TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 30 * time.Second,
		ExpectContinueTimeout: time.Second, DisableCompression: true,
	}
	proxy := &httputil.ReverseProxy{Transport: t, FlushInterval: -1, ErrorLog: log.New(io.Discard, "", 0),
		Rewrite: func(p *httputil.ProxyRequest) {
			p.SetURL(u)
			if cfg.PreserveHost {
				p.Out.Host = p.In.Host
			}
			p.SetXForwarded()
			stripPrivate(p.Out.Header)
			if !cfg.DisableAcceptEncodingNormalization && (p.In.Method == http.MethodGet || p.In.Method == http.MethodPost) && p.Out.Header.Get("Upgrade") == "" {
				normalizeAcceptEncoding(p.Out.Header)
			}
		},
		ModifyResponse: e.observe,
		ErrorHandler: func(w http.ResponseWriter, req *http.Request, err error) {
			reason := classifyUpstreamError(err)
			c.RecordUpstreamError(reason)
			slog.Warn("upstream request failed", "reason", reason)
			if ticket, ok := req.Context().Value(responseKey{}).(responseTicket); ok && ticket.admission.HasLease() {
				c.ObserveAdmission(ticket.admission, ticket.facts)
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
	f, allowed, a := p.edge.AuthorizeAdmission(w, r, 429, false)
	if !allowed {
		return
	}
	ctx := context.WithValue(r.Context(), responseKey{}, responseTicket{f.Response(), a})
	r = r.WithContext(ctx)
	// The HTTP/1 Transport probes for EOF after sending Content-Length.
	// A fast origin may already be streaming its response. Prevent net/http
	// from draining and closing the inbound body under that final read,
	// which would abort the upstream connection (golang/go#83619).
	if r.ProtoMajor == 1 && r.ContentLength > 0 {
		if err := http.NewResponseController(w).EnableFullDuplex(); err != nil && !errors.Is(err, http.ErrNotSupported) {
			p.proxy.ErrorHandler(w, r, err)
			return
		}
	}
	p.proxy.ServeHTTP(w, r)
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
