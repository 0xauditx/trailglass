package console

import (
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/0xauditx/trailglass/internal/observability"
)

// Messages are invalidations, not copies of potentially large snapshots.
type hub struct {
	mu      sync.Mutex
	clients map[chan struct{}]bool
	closed  bool
	metrics *observability.Metrics
}

func (h *hub) notify() {
	h.mu.Lock()
	defer h.mu.Unlock()
	for ch := range h.clients {
		select {
		case ch <- struct{}{}:
		default:
			delete(h.clients, ch)
			close(ch)
		}
	}
	h.metrics.Clients(len(h.clients))
}

func (h *hub) close() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.closed = true
	for ch := range h.clients {
		close(ch)
		delete(h.clients, ch)
	}
	h.metrics.Clients(0)
}

func (h *hub) subscribe() chan struct{} {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed || len(h.clients) >= 32 {
		return nil
	}
	ch := make(chan struct{}, 64)
	h.clients[ch] = true
	h.metrics.Clients(len(h.clients))
	return ch
}

func (h *hub) stream(w http.ResponseWriter, r *http.Request) {
	ch := h.subscribe()
	if ch == nil {
		w.WriteHeader(503)
		return
	}
	defer func() { h.mu.Lock(); delete(h.clients, ch); h.metrics.Clients(len(h.clients)); h.mu.Unlock() }()
	w.Header().Set("Content-Type", "text/event-stream")
	ctrl := http.NewResponseController(w)
	tick := time.NewTicker(15 * time.Second)
	defer tick.Stop()
	for msg := "data: refresh\n\n"; ; {
		if err := ctrl.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil {
			return
		}
		if _, err := io.WriteString(w, msg); err != nil || ctrl.Flush() != nil {
			return
		}
		_ = ctrl.SetWriteDeadline(time.Time{})
		select {
		case <-r.Context().Done():
			return
		case _, ok := <-ch:
			if !ok {
				return
			}
			msg = "data: refresh\n\n"
		case <-tick.C:
			msg = ": heartbeat\n\n"
		}
	}
}
