package shield

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/0xauditx/trailglass/internal/fingerprint"
)

type helloKey struct{}

// Server installs a connection-local slot. The handshake context descends
// from ConnContext, including when HTTP/2 takes ownership after ALPN.
func Server(addr string, h http.Handler) *http.Server {
	s := &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 60 * time.Second, IdleTimeout: 90 * time.Second, MaxHeaderBytes: 65536}
	s.ConnContext = func(ctx context.Context, _ net.Conn) context.Context {
		return context.WithValue(ctx, helloKey{}, new(atomic.Pointer[string]))
	}
	s.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{"h2", "http/1.1"}, GetConfigForClient: func(info *tls.ClientHelloInfo) (*tls.Config, error) {
		if slot, ok := info.Context().Value(helloKey{}).(*atomic.Pointer[string]); ok {
			ja4 := fingerprint.JA4(info)
			slot.CompareAndSwap(nil, &ja4)
		}
		return nil, nil
	}}
	return s
}

func JA4(r *http.Request) string {
	if slot, ok := r.Context().Value(helloKey{}).(*atomic.Pointer[string]); ok {
		if value := slot.Load(); value != nil {
			return *value
		}
	}
	return "unknown"
}

// CertReloader publishes only fully loaded key pairs. GetCertificate shares
// the immutable pair with in-flight handshakes across a reload.
type CertReloader struct {
	certFile, keyFile string
	current           atomic.Pointer[tls.Certificate]
}

func NewCertReloader(certFile, keyFile string) (*CertReloader, error) {
	r := &CertReloader{certFile: certFile, keyFile: keyFile}
	if err := r.Reload(); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *CertReloader) Reload() error {
	pair, err := tls.LoadX509KeyPair(r.certFile, r.keyFile)
	if err != nil {
		return err
	}
	r.current.Store(&pair)
	return nil
}

func (r *CertReloader) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return r.current.Load(), nil
}
