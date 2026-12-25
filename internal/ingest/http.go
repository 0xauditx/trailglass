package ingest

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/0xauditx/trailglass/internal/event"
	"github.com/0xauditx/trailglass/internal/observability"
)

const DefaultAddr = "127.0.0.1:8788"
const maxBody = 1 << 20
const maxBatch = 500

type Server struct {
	HTTP    *http.Server
	queue   chan []event.Event
	mu      sync.Mutex
	stopped bool
	digest  [32]byte
	auth    bool
	limit   int
	metrics *observability.Metrics
}

func NewServer(addr string, token []byte, capacity, limit int, m *observability.Metrics) (*Server, error) {
	if addr == "" {
		addr = DefaultAddr
	}
	endpoint, err := netip.ParseAddrPort(addr)
	if err != nil || !endpoint.Addr().IsLoopback() && len(token) == 0 || capacity < 1 || limit < 1 || limit > event.MaxBytes || m == nil {
		return nil, errors.New("invalid ingest configuration (use a numeric bind address and require a token off loopback)")
	}
	s := &Server{queue: make(chan []event.Event, capacity), auth: len(token) > 0, digest: sha256.Sum256(token), limit: limit, metrics: m}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/events", s.post)
	s.HTTP = &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16384}
	return s, nil
}

func (s *Server) Batches() <-chan []event.Event { return s.queue }
func (s *Server) Stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.stopped {
		s.stopped = true
		close(s.queue)
	}
}

func (s *Server) enqueue(batch []event.Event) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopped {
		return 503
	}
	select {
	case s.queue <- batch:
		return 202
	default:
		s.metrics.Drop("queue_full", len(batch))
		return 429
	}
}

func (s *Server) post(w http.ResponseWriter, r *http.Request) {
	if s.auth {
		value, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || value == "" {
			w.Header().Set("WWW-Authenticate", "Bearer")
			w.WriteHeader(401)
			return
		}
		h := sha256.Sum256([]byte(value))
		if subtle.ConstantTimeCompare(h[:], s.digest[:]) != 1 || len(r.Header.Values("Authorization")) != 1 {
			w.WriteHeader(403)
			return
		}
	}
	media, p, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/x-ndjson" || len(p) > 0 && (len(p) != 1 || !strings.EqualFold(p["charset"], "utf-8")) || len(r.Header.Values("Content-Type")) != 1 {
		w.WriteHeader(415)
		return
	}
	body := http.MaxBytesReader(w, r.Body, maxBody)
	defer body.Close()
	b, err := io.ReadAll(body)
	var large *http.MaxBytesError
	if errors.As(err, &large) {
		w.WriteHeader(413)
		return
	}
	if err != nil {
		w.WriteHeader(400)
		return
	}
	var batch []event.Event
	stats, err := (Reader{Strict: true, MaxBytes: s.limit}).Read(bytes.NewReader(b), func(v event.Event) error {
		if len(batch) == maxBatch {
			return errors.New("batch too large")
		}
		batch = append(batch, v)
		return nil
	})
	if err != nil || len(batch) == 0 {
		s.metrics.Drop("malformed", max(1, int(stats.Malformed)))
		w.WriteHeader(400)
		return
	}
	code := s.enqueue(batch)
	if code != 202 {
		w.WriteHeader(code)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(202)
	json.NewEncoder(w).Encode(map[string]int{"accepted": len(batch)})
}
