// Package ingest turns bounded local telemetry into canonical events.
package ingest

import (
	"bytes"
	"fmt"
	"io"

	"github.com/0xauditx/trailglass/internal/event"
)

type Parser func([]byte) (event.Event, error)
type Reader struct {
	Parse    Parser
	MaxBytes int
	Strict   bool
	OnError  func(LineError)
}

type Stats struct{ Lines, Accepted, Malformed uint64 }
type LineError struct {
	Line     uint64
	Oversize bool
}

func (e LineError) Error() string {
	if e.Oversize {
		return fmt.Sprintf("line %d exceeds event size limit", e.Line)
	}
	return fmt.Sprintf("line %d: invalid event", e.Line)
}

type stream struct {
	Reader
	Stats
	line []byte
	emit func(event.Event) error
}

func (r Reader) newStream(emit func(event.Event) error) *stream {
	if r.MaxBytes <= 0 || r.MaxBytes > event.MaxBytes {
		r.MaxBytes = event.MaxBytes
	}
	if r.Parse == nil {
		r.Parse = event.ParseEvent
	}
	return &stream{Reader: r, emit: emit}
}

func (s *stream) finish() error {
	s.Lines++
	b := bytes.TrimSuffix(s.line, []byte{'\r'})
	defer clear(s.line)
	s.line = s.line[:0]
	var v event.Event
	err := event.ErrInvalid
	if len(b) <= s.MaxBytes {
		v, err = s.Parse(b)
	}
	if err != nil {
		s.Malformed++
		e := LineError{s.Lines, len(b) > s.MaxBytes}
		if s.OnError != nil {
			s.OnError(e)
		}
		if s.Strict {
			return e
		}
		return nil
	}
	if err = s.emit(v); err != nil {
		return err
	}
	s.Accepted++
	return nil
}

// Drain oversized records through LF, retaining at most the limit plus CR
// and an overflow sentinel. Follow keeps an unfinished record across EOF.
func (s *stream) read(r io.Reader, follow bool) error {
	var buf [32768]byte
	for {
		n, err := r.Read(buf[:])
		for b := buf[:n]; len(b) > 0; {
			piece, rest, end := bytes.Cut(b, []byte{'\n'})
			s.line = append(s.line, piece[:min(len(piece), s.MaxBytes+2-len(s.line))]...)
			if end {
				if e := s.finish(); e != nil {
					return e
				}
			}
			b = rest
		}
		if err == io.EOF {
			if !follow && len(s.line) > 0 {
				return s.finish()
			}
			return nil
		}
		if err != nil {
			return err
		}
	}
}

func (r Reader) Read(src io.Reader, emit func(event.Event) error) (Stats, error) {
	s := r.newStream(emit)
	err := s.read(src, false)
	return s.Stats, err
}
