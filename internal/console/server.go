// Package console serves a local, read-only view of bounded evidence.
package console

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/0xauditx/trailglass/internal/observability"
	"github.com/0xauditx/trailglass/internal/policy"
)

//go:embed index.html
var index []byte

const DefaultAddr = "127.0.0.1:8787"

type Server struct {
	HTTP    *http.Server
	hub     hub
	current atomic.Pointer[Snapshot]
}

func New(addr string, m *observability.Metrics) (*Server, error) {
	if addr == "" {
		addr = DefaultAddr
	}
	endpoint, err := netip.ParseAddrPort(addr)
	if err != nil || !endpoint.Addr().IsLoopback() || m == nil {
		return nil, errors.New("console requires a loopback IP address")
	}
	s := &Server{hub: hub{clients: map[chan struct{}]bool{}, metrics: m}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /favicon.ico", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "image/svg+xml")
		w.Write([]byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 34"><path d="M3 7 16 1 29 7V18Q28 26 16 33Q4 26 3 18Z" fill="#183a3b" stroke="#62e5bc" stroke-width="2"/><path d="M8 20 14 12 22 19 24 10" stroke="#62e5bc" fill="none" stroke-width="2"/></svg>`))
	})
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(index)
	})
	mux.HandleFunc("GET /api/snapshot", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(s.current.Load())
	})
	mux.HandleFunc("GET /api/export", s.export)
	mux.HandleFunc("GET /api/events", s.hub.stream)
	mux.Handle("GET /metrics", m)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok\n")) })
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Cache-Control", "no-store")
		mux.ServeHTTP(w, r)
	})
	s.HTTP = &http.Server{Addr: addr, Handler: handler, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16384}
	return s, nil
}

// Publish transfers ownership. Callers must not mutate the snapshot afterward.
func (s *Server) Publish(v Snapshot) { s.current.Store(&v); s.hub.notify() }
func (s *Server) Close()             { s.hub.close() }

func (s *Server) export(w http.ResponseWriter, r *http.Request) {
	v := s.current.Load()
	if v == nil || len(v.Plans) == 0 {
		http.Error(w, "No active plans for review.", 404)
		return
	}
	format := r.URL.Query().Get("format")
	var buf bytes.Buffer
	if format == policy.Nginx {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	} else {
		w.Header().Set("Content-Type", "application/json")
		buf.WriteByte('[')
	}
	for i, p := range v.Plans {
		data, err := policy.Export(format, p)
		if err != nil {
			http.Error(w, "Invalid review format or plan.", 400)
			return
		}
		if i > 0 && format != policy.Nginx {
			buf.WriteByte(',')
		}
		buf.Write(data)
	}
	if format != policy.Nginx {
		buf.WriteByte(']')
	}
	w.Write(buf.Bytes())
}
