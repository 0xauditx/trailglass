// Package inspect observes bounded HTTP prefixes without changing forwarded data.
package inspect

import (
	"io"
	"mime"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
)

const (
	defaultBytes        = 64 << 10
	defaultDecompressed = 256 << 10
	defaultBudget       = 16 << 20
)

// Limiter reserves raw and (for gzip) expanded prefix capacity up front.
// The zero value admits no buffers. A failed reservation never waits.
type Limiter struct{ remaining atomic.Int64 }

func NewLimiter(budget int64) *Limiter {
	l := new(Limiter)
	l.remaining.Store(max(budget, 0))
	return l
}

func (l *Limiter) reserve(n int64) bool {
	if n <= 0 { // includes overflow of a configured raw + expanded limit
		return false
	}
	for {
		available := l.remaining.Load()
		if available < n {
			return false
		}
		if l.remaining.CompareAndSwap(available, available-n) {
			return true
		}
	}
}

var global = NewLimiter(defaultBudget)

type Options struct {
	MaxBytes             int
	MaxDecompressedBytes int
	SensitiveKeys        []string
	ContentEncoding      string // for ScanJSON; WrapBody uses the response header
	Limiter              *Limiter
}

func (o Options) normalized() Options {
	if o.MaxBytes <= 0 {
		o.MaxBytes = defaultBytes
	}
	if o.MaxDecompressedBytes <= 0 {
		o.MaxDecompressedBytes = defaultDecompressed
	}
	if o.Limiter == nil {
		o.Limiter = global
	}
	return o
}

type Summary struct {
	SkippedReason    string
	Truncated        bool
	RecordCount      int
	SensitiveKeyHits int
	// Fraction of observed object fields whose key is sensitive, including repeats.
	SensitiveFieldDensity float64
}

func mediaType(h http.Header) string {
	t, _, err := mime.ParseMediaType(h.Get("Content-Type"))
	if err != nil {
		return ""
	}
	return t
}

func skipReason(resp *http.Response) string {
	switch {
	case resp.Request != nil && resp.Request.Method == http.MethodHead:
		return "head"
	case resp.StatusCode == 101 || resp.Header.Get("Upgrade") != "":
		return "upgrade"
	case resp.StatusCode == 204 || resp.StatusCode == 304 || resp.Body == nil || resp.Body == http.NoBody:
		return "no_body"
	}
	t := mediaType(resp.Header)
	if t == "text/event-stream" {
		return "sse"
	}
	if t != "application/json" && !(strings.HasPrefix(t, "application/") && strings.HasSuffix(t, "+json") && len(t) > len("application/+json")) {
		return "non_json"
	}
	return ""
}

func encoding(h http.Header) string {
	return strings.ToLower(strings.TrimSpace(strings.Join(h.Values("Content-Encoding"), ",")))
}

// WrapBody reports skipped responses immediately. Otherwise the caller drives
// inspection by reading and closing resp.Body, with no background readers.
func WrapBody(resp *http.Response, opt Options, onDone func(Summary)) {
	if onDone == nil {
		return
	}
	reason := skipReason(resp)
	opt = opt.normalized()
	opt.ContentEncoding = encoding(resp.Header)
	charge := int64(opt.MaxBytes)
	if reason == "" {
		switch opt.ContentEncoding {
		case "", "identity":
		case "gzip":
			charge += int64(opt.MaxDecompressedBytes)
		default:
			reason = "unsupported_encoding"
		}
	}
	if reason == "" && !opt.Limiter.reserve(charge) {
		reason = "global_budget_exceeded"
	}
	if reason != "" {
		onDone(Summary{SkippedReason: reason})
		return
	}
	resp.Body = &body{src: resp.Body, opt: opt, done: onDone, charge: charge, buf: make([]byte, 0, opt.MaxBytes)}
}

type body struct {
	src    io.ReadCloser
	opt    Options
	done   func(Summary)
	charge int64
	// Never hold the lock across upstream I/O: Close must unblock Read.
	mu                    sync.Mutex
	buf                   []byte
	clipped               bool
	finishOnce, closeOnce sync.Once
	closeErr              error
}

func (b *body) Read(p []byte) (int, error) {
	n, err := b.src.Read(p)
	b.mu.Lock()
	if b.buf != nil {
		take := min(n, cap(b.buf)-len(b.buf))
		b.buf = append(b.buf, p[:take]...)
		b.clipped = b.clipped || take < n
	}
	b.mu.Unlock()
	if err != nil {
		b.finish(err != io.EOF)
	}
	return n, err
}

func (b *body) Close() error {
	b.closeOnce.Do(func() { b.closeErr = b.src.Close() })
	b.finish(true)
	return b.closeErr
}

// Finish releases the prefix without closing or draining the transport.
func (b *body) Finish() { b.finish(true) }

func (b *body) finish(early bool) {
	var report *Summary
	b.finishOnce.Do(func() {
		b.mu.Lock()
		data, clipped := b.buf, b.clipped
		b.buf = nil
		b.mu.Unlock()
		s := ScanJSON(data, b.opt)
		s.Truncated = s.Truncated || early || clipped
		b.opt.Limiter.remaining.Add(b.charge)
		report = &s
	})
	// Run callbacks outside sync.Once so a callback can close the response.
	if report != nil {
		b.done(*report)
	}
}
