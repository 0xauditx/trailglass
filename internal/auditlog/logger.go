// Package auditlog writes a bounded stream of opaque decision records.
package auditlog

import (
	"encoding/json"
	"errors"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/event"
	"github.com/0xauditx/trailglass/internal/fingerprint"
)

const (
	capacity  = 4096
	ioTimeout = 5 * time.Second
)

type entry struct {
	decision enforce.DecisionRecord
	reopen   chan error
}

type Logger struct {
	path    string
	queue   chan entry
	done    chan struct{}
	dropped atomic.Uint64
	mu      sync.RWMutex // guards queue closure only, never held exclusively during I/O
	closed  bool
	err     error // writer-owned until done closes
}

func openFile(path string) (*os.File, error) {
	if path == "-" {
		return os.Stdout, nil
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err == nil && info.Mode() != 0600 {
		err = errors.New("audit log must be a regular file with mode 0600")
	}
	if err != nil {
		return nil, errors.Join(err, f.Close())
	}
	return f, nil
}

func Open(path string) (*Logger, error) {
	f, err := openFile(path)
	if err != nil {
		return nil, err
	}
	l := &Logger{path: path, queue: make(chan entry, capacity), done: make(chan struct{})}
	go l.run(f)
	return l, nil
}

// Log takes ownership of a copy without waiting for the writer or rotation.
func (l *Logger) Log(d enforce.DecisionRecord) {
	if !l.mu.TryRLock() {
		l.dropped.Add(1)
		return
	}
	defer l.mu.RUnlock()
	if !l.closed {
		select {
		case l.queue <- entry{decision: d.Clone()}:
			return
		default:
		}
	}
	l.dropped.Add(1)
}

func (l *Logger) Dropped() uint64 { return l.dropped.Load() }

// Reopen is a FIFO barrier. Only a successfully opened replacement takes
// over, and records already enqueued finish on the previous descriptor.
func (l *Logger) Reopen() error {
	l.mu.RLock()
	if l.closed {
		l.mu.RUnlock()
		return os.ErrClosed
	}
	if l.path == "-" {
		l.mu.RUnlock()
		return nil
	}
	ack := make(chan error, 1)
	timer := time.NewTimer(ioTimeout)
	defer timer.Stop()
	select {
	case l.queue <- entry{reopen: ack}:
		l.mu.RUnlock()
	case <-timer.C:
		l.mu.RUnlock()
		return os.ErrDeadlineExceeded
	}
	select {
	case err := <-ack:
		return err
	case <-timer.C:
		return os.ErrDeadlineExceeded
	}
}

// Close drains admitted records. A stalled filesystem or stdout consumer
// cannot hold up process shutdown indefinitely. The process owns stdout.
func (l *Logger) Close() error {
	l.mu.Lock()
	if !l.closed {
		l.closed = true
		close(l.queue)
	}
	l.mu.Unlock()
	select {
	case <-l.done:
		return l.err
	case <-time.After(ioTimeout):
		return os.ErrDeadlineExceeded
	}
}

func (l *Logger) run(f *os.File) {
	defer close(l.done)
	enc := json.NewEncoder(f)
	for e := range l.queue {
		if e.reopen != nil {
			next, err := openFile(l.path)
			if err == nil {
				err = errors.Join(f.Sync(), f.Close())
				f = next
				enc = json.NewEncoder(f)
			}
			e.reopen <- err
			continue
		}
		if err := enc.Encode(project(e.decision)); err != nil {
			l.dropped.Add(1)
			if l.err == nil {
				l.err = err
			}
			// An Encoder retains its first write error.
			enc = json.NewEncoder(f)
		}
	}
	if l.path != "-" {
		l.err = errors.Join(l.err, f.Sync(), f.Close())
	}
}

// Project an explicit schema so future transport fields cannot leak into SIEM.
type record struct {
	Timestamp        time.Time `json:"timestamp"`
	Kind             string    `json:"event_kind"`
	DecisionID       string    `json:"decision_id"`
	TenantRef        string    `json:"tenant_ref"`
	Mode             string    `json:"mode"`
	Action           string    `json:"action"`
	WouldAction      string    `json:"would_action"`
	Scope            string    `json:"scope"`
	TargetRef        string    `json:"target_ref"`
	DetectorID       string    `json:"detector_id"`
	RouteAllowanceID string    `json:"route_allowance_id,omitempty"`
	ExemptionID      string    `json:"exemption_id,omitempty"`
	ReasonCodes      []string  `json:"reason_codes"`
	EvidenceRefs     []string  `json:"evidence_refs"`
	JA4              string    `json:"ja4"`
	PolicyVersion    string    `json:"policy_version"`
	Degraded         bool      `json:"degraded"`
	ExpiresAt        time.Time `json:"expires_at"`
}

func ref(s string) string {
	if event.ValidRef(s) {
		return s
	}
	return ""
}

func refs(values []string) []string {
	out := make([]string, 0, len(values))
	for _, v := range values {
		if event.ValidRef(v) {
			out = append(out, v)
		}
	}
	return out
}

func project(d enforce.DecisionRecord) record {
	ja4 := d.JA4
	if !fingerprint.ParseJA4(ja4).Valid {
		ja4 = "unknown"
	}
	return record{
		Timestamp: d.DecidedAt.UTC(), Kind: "trailglass_decision", DecisionID: ref(d.DecisionID), TenantRef: ref(d.TenantRef),
		Mode: ref(string(d.Mode)), Action: ref(string(d.Action)), WouldAction: ref(string(d.WouldAction)), Scope: ref(string(d.Scope)),
		TargetRef: ref(d.TargetRef), DetectorID: ref(d.DetectorID), ExemptionID: ref(d.ExemptionID), RouteAllowanceID: ref(d.RouteAllowanceID),
		ReasonCodes: refs(d.ReasonCodes), EvidenceRefs: refs(d.EvidenceRefs),
		JA4: ja4, PolicyVersion: ref(d.PolicyVersion), Degraded: d.Degraded, ExpiresAt: d.ExpiresAt.UTC(),
	}
}
