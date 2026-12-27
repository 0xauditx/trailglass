package inspect

import (
	"bytes"
	"encoding/json"
)

// buf holds only the current event's joined data lines and unfinished line.
// The JSON scanner (including its token budget) is shared by all events.
type sseScanner struct {
	jsonScanner
	buf                       []byte
	lineStart                 int
	started, afterCR          bool
	valid, stopped, truncated bool
}

func (s *sseScanner) feed(data []byte, limit int) int {
	for i, c := range data {
		if s.afterCR {
			s.afterCR = false
			if c == '\n' {
				continue
			}
		}
		if s.stopped {
			return i
		}
		switch c {
		case '\r', '\n':
			s.afterCR = c == '\r'
			s.endLine()
		default:
			// Grow on demand without allocating the entire raw prefix for
			// streams of small events. gzip reuses its expanded prefix here.
			if len(s.buf) == cap(s.buf) {
				buf := make([]byte, len(s.buf), min(limit, max(256, 2*cap(s.buf))))
				copy(buf, s.buf)
				s.buf = buf
			}
			s.buf = append(s.buf, c)
		}
	}
	// A stream can idle for minutes between events. Reuse scratch within
	// the read, but don't retain a completed event while waiting for more.
	if len(s.buf) == 0 {
		s.buf = nil
	}
	return len(data)
}

func (s *sseScanner) endLine() {
	line := s.buf[s.lineStart:]
	if !s.started {
		s.started = true
		line = bytes.TrimPrefix(line, []byte("\xef\xbb\xbf"))
	}
	s.buf = s.buf[:s.lineStart]
	switch {
	case len(line) == 0:
		s.dispatch()
	case bytes.HasPrefix(line, []byte("data:")):
		s.buf = append(s.buf, bytes.TrimPrefix(line[5:], []byte{' '})...)
		s.buf = append(s.buf, '\n')
	case bytes.Equal(line, []byte("data")):
		s.buf = append(s.buf, '\n')
	}
	s.lineStart = len(s.buf)
}

func (s *sseScanner) dispatch() {
	frame := bytes.TrimSpace(s.buf)
	s.buf = s.buf[:0]
	// Validate before updating shared counts so malformed events cannot
	// contribute partial records.
	if len(frame) == 0 || (frame[0] != '{' && frame[0] != '[') || bytes.Equal(frame, []byte("[DONE]")) || !json.Valid(frame) {
		return
	}
	s.valid = true
	var result Summary
	s.scanJSON(frame, &result)
	s.truncated = result.Truncated
	s.dec = nil
	s.stopped = s.truncated || s.tokens == maxTokens
}

func (s *sseScanner) snapshot() Summary {
	r := s.summary(Summary{Truncated: s.truncated})
	if !s.valid {
		r.SkippedReason = "sse"
	}
	return r
}

func (s *sseScanner) result(truncated bool) prefixResult {
	before := s.snapshot()
	if len(s.buf) == 0 {
		before.Truncated = before.Truncated || truncated
		return prefixResult{Summary: before}
	}
	if len(s.buf) > s.lineStart {
		s.endLine()
	}
	// An unfinished MCP frame can already contain complete business rows.
	// A complete event missing only its delimiter still requires clean EOF.
	frame := bytes.TrimSpace(s.buf)
	if m := inspectEnvelopeResult(frame); m != nil && !json.Valid(frame) {
		var result Summary
		s.decodeJSON(bytes.NewReader(frame), &result, m)
		s.valid, s.truncated, s.dec = true, true, nil
		return prefixResult{Summary: s.snapshot()}
	}
	if truncated {
		before.Truncated = true
		return prefixResult{Summary: before}
	}
	s.dispatch()
	return prefixResult{Summary: s.snapshot(), beforeEOF: &before}
}
