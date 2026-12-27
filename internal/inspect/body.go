// Package inspect observes bounded HTTP prefixes without changing forwarded data.
package inspect

import (
	"bytes"
	"compress/gzip"
	"encoding/csv"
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
	MaxBytes              int
	MaxDecompressedBytes  int
	SensitiveKeys         []string
	CollectionKeys        []string
	DefaultCollectionMode bool
	csvHeaderAbsent       bool
	ContentEncoding       string // for ScanJSON; WrapBody uses the response header
	Limiter               *Limiter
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
	BytesObserved    int64
	SkippedReason    string
	Truncated        bool
	RecordCount      int
	SensitiveKeyHits int
	// Fraction of observed object fields whose key is sensitive, including repeats.
	SensitiveFieldDensity float64
}

func mediaType(h http.Header) (string, map[string]string) {
	t, params, err := mime.ParseMediaType(h.Get("Content-Type"))
	if err != nil {
		return "", nil
	}
	return t, params
}

func skipReason(resp *http.Response, t string) string {
	switch {
	case resp.Request != nil && resp.Request.Method == http.MethodHead:
		return "head"
	case resp.StatusCode == 101 || resp.Header.Get("Upgrade") != "":
		return "upgrade"
	case resp.StatusCode == 204 || resp.StatusCode == 304 || resp.Body == nil || resp.Body == http.NoBody:
		return "no_body"
	}
	switch t {
	case "text/csv", "application/x-ndjson", "application/ndjson", "text/event-stream":
		return ""
	}
	if !isJSON(t) {
		return "non_json"
	}
	return ""
}

func isJSON(t string) bool {
	return t == "application/json" || strings.HasPrefix(t, "application/") && strings.HasSuffix(t, "+json") && len(t) > len("application/+json")
}

func encoding(h http.Header) string {
	return strings.ToLower(strings.TrimSpace(strings.Join(h.Values("Content-Encoding"), ",")))
}

// WrapBody reports bodyless responses and upgrades immediately. Other streams
// report on EOF or close, including those that only need byte metering.
func WrapBody(resp *http.Response, opt Options, onDone func(Summary)) {
	if onDone == nil {
		return
	}
	t, params := mediaType(resp.Header)
	opt.csvHeaderAbsent = strings.EqualFold(params["header"], "absent")
	reason := skipReason(resp, t)
	switch reason {
	case "head", "upgrade", "no_body":
		onDone(Summary{SkippedReason: reason})
		return
	}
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
	b := &body{src: resp.Body, done: onDone}
	b.result.SkippedReason = reason
	if reason == "" {
		b.opt, b.media, b.charge = opt, t, charge
		if t == "text/event-stream" && opt.ContentEncoding != "gzip" {
			b.sse = &sseScanner{jsonScanner: newScanner(opt)}
		} else {
			b.buf = make([]byte, 0, opt.MaxBytes)
		}
	}
	resp.Body = b
}

type body struct {
	src    io.ReadCloser
	opt    Options
	done   func(Summary)
	charge int64
	media  string
	// Never hold the lock across upstream I/O: Close must unblock Read.
	mu                    sync.Mutex
	buf                   []byte
	sse                   *sseScanner
	result                prefixResult
	observed, inspected   int64
	afterCR               bool
	finishOnce, closeOnce sync.Once
	closeErr              error
}

func (b *body) Read(p []byte) (int, error) {
	n, err := b.src.Read(p)
	b.mu.Lock()
	b.observed += int64(n)
	if b.charge != 0 {
		take := min(n, b.opt.MaxBytes-int(b.inspected))
		if b.sse != nil {
			take = b.sse.feed(p[:take], b.opt.MaxBytes)
		} else {
			b.buf = append(b.buf, p[:take]...)
		}
		b.inspected += int64(take)
		if b.inspected == int64(b.opt.MaxBytes) || (b.sse != nil && b.sse.stopped) {
			b.release(b.observed > b.inspected)
		}
	} else if b.afterCR && n > 0 {
		// The last token ended at CR. A split LF belongs to that delimiter.
		b.afterCR = false
		if p[0] == '\n' {
			b.inspected++
		}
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
		if b.charge != 0 {
			b.release(early)
		}
		s := b.result.Summary
		if b.media != "" && (early || b.observed > b.inspected) {
			if b.result.beforeEOF != nil {
				s = *b.result.beforeEOF
			}
			s.Truncated = true
		}
		s.BytesObserved = b.observed
		b.mu.Unlock()
		report = &s
	})
	// Run callbacks outside sync.Once so a callback can close the response.
	if report != nil {
		b.done(*report)
	}
}

// release runs with mu held. Only the counters survive prefix exhaustion.
// A saturated prefix can still be followed by clean EOF with no more bytes.
func (b *body) release(truncated bool) {
	if b.sse != nil {
		b.afterCR = b.sse.stopped && b.sse.afterCR && b.inspected < int64(b.opt.MaxBytes)
		b.result = b.sse.result(truncated)
		b.sse = nil
	} else {
		b.result = scanBuffered(b.buf, b.opt, b.media, truncated)
		b.buf = nil
	}
	b.opt.Limiter.remaining.Add(b.charge)
	b.charge = 0
}

// Only clean EOF can complete a final SSE event, CSV row or NDJSON line. Keep
// both counts when the last read filled the prefix exactly, never the bytes.
type prefixResult struct {
	Summary
	beforeEOF *Summary
}

func scanPrefix(data []byte, opt Options, media string, truncated bool) Summary {
	return scanBuffered(data, opt, media, truncated).Summary
}

func scanBuffered(data []byte, opt Options, media string, truncated bool) prefixResult {
	s := prefixResult{Summary: Summary{Truncated: truncated || len(data) > opt.MaxBytes}}
	if media == "text/event-stream" {
		s.SkippedReason = "sse"
	}
	data = data[:min(len(data), opt.MaxBytes)]
	switch strings.ToLower(strings.TrimSpace(opt.ContentEncoding)) {
	case "", "identity":
	case "gzip":
		gz, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			s.Truncated = true
			return s
		}
		defer gz.Close()
		data, err = io.ReadAll(io.LimitReader(gz, int64(opt.MaxDecompressedBytes)))
		s.Truncated = s.Truncated || err != nil
		if !s.Truncated && len(data) == opt.MaxDecompressedBytes {
			// LimitReader hides the gzip trailer at the exact boundary.
			var probe [1]byte
			n, err := gz.Read(probe[:])
			s.Truncated = n != 0 || err != io.EOF
		}
	default:
		return prefixResult{Summary: Summary{SkippedReason: "unsupported_encoding"}}
	}
	scanner := newScanner(opt)
	switch media {
	case "text/event-stream":
		events := sseScanner{jsonScanner: scanner, buf: data[:0]}
		n := events.feed(data, len(data))
		return events.result(s.Truncated || n < len(data))
	case "text/csv":
		// A clipped unquoted field looks like a valid final row to encoding/csv.
		if s.Truncated {
			data = data[:bytes.LastIndexByte(data, '\n')+1]
		}
		scanner.scanCSV(data, &s, !opt.csvHeaderAbsent)
	case "application/x-ndjson", "application/ndjson":
		scanner.scanNDJSON(data, &s)
	default:
		scanner.scanJSON(data, &s.Summary)
	}
	s.Summary = scanner.summary(s.Summary)
	return s
}

func (scanner *jsonScanner) summary(s Summary) Summary {
	s.RecordCount = scanner.records
	s.SensitiveKeyHits = scanner.distinct
	if scanner.fields > 0 {
		s.SensitiveFieldDensity = float64(scanner.hits) / float64(scanner.fields)
	}
	return s
}

func (j *jsonScanner) scanCSV(data []byte, s *prefixResult, header bool) {
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	r := csv.NewReader(bytes.NewReader(data))
	r.ReuseRecord = true
	r.FieldsPerRecord = -1
	for {
		row, err := r.Read()
		if err == io.EOF {
			return
		}
		if err != nil {
			s.Truncated = true
			return
		}
		nonempty := false
		for _, v := range row {
			if strings.TrimSpace(v) != "" {
				nonempty = true
				break
			}
		}
		if !nonempty {
			continue
		}
		if r.InputOffset() == int64(len(data)) && data[len(data)-1] != '\n' {
			before := j.summary(s.Summary)
			s.beforeEOF = &before
		}
		if header {
			for _, name := range row {
				j.field(strings.ToLower(strings.TrimSpace(name)))
			}
			header = false
		} else {
			j.records++
		}
	}
}
