package gateway

import (
	"crypto/sha256"
	"time"

	"github.com/0xauditx/trailglass/internal/live"
	"github.com/0xauditx/trailglass/internal/state"
)

const (
	pendingLimit = 65536
	terminalTTL  = 2 * time.Minute
)

type terminal struct {
	expired bool
	digest  [sha256.Size]byte
}

func (s *Server) startPending() {
	s.stop, s.done = make(chan struct{}), make(chan struct{})
	s.settling = make(map[state.Key]bool)
	s.recentTerminal = state.NewCache(pendingLimit, 1, func(_ state.Key, _ terminal, why state.Removal) {
		if why != state.Expired {
			s.metrics.evictions.Add(1)
		}
	})
	s.pending = state.NewCache(pendingLimit, 1, s.expire)
	go func() {
		defer close(s.done)
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-s.stop:
				return
			case now := <-ticker.C:
				s.pendingMu.Lock()
				s.advance(now)
				s.pendingMu.Unlock()
			}
		}
	}()
}

// Close joins the sweeper after the caller shuts down HTTP.
func (s *Server) Close() {
	if s.stop != nil {
		s.closeOnce.Do(func() { close(s.stop) })
		<-s.done
	}
}

func (s *Server) advance(now time.Time) {
	s.recentTerminal.Advance(now)
	s.pending.Advance(now)
}

func (s *Server) expire(k state.Key, p pendingRequest, _ state.Removal) {
	s.metrics.pending.Add(-1)
	s.metrics.expired.Add(1)
	s.recentTerminal.Put(k, terminal{expired: true, digest: p.digest}, time.Now().Add(terminalTTL))
}

func (s *Server) acquire() bool {
	s.pendingMu.Lock()
	defer s.pendingMu.Unlock()
	s.advance(time.Now())
	if s.admitting+s.pending.Len()+len(s.settling) >= pendingLimit {
		s.metrics.rejections.Add(1)
		return false
	}
	s.admitting++
	return true
}

func (s *Server) register(f live.RequestFacts, a live.Admission, allowed bool) {
	s.pendingMu.Lock()
	defer s.pendingMu.Unlock()
	s.admitting--
	if !allowed {
		return
	}
	ttl := 2 * a.BudgetWindow()
	if ttl == 0 {
		ttl = 2 * time.Minute
	}
	f.ReservedCost = a.ReservedCost()
	p := pendingRequest{facts: f.Response(), admission: a, expires: time.Now().Add(ttl)}
	s.pending.Put(state.Key{Tenant: s.tenant, ID: f.RequestID}, p, p.expires)
	s.metrics.pending.Add(1)
	s.metrics.expected.Add(1)
}
