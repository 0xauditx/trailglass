package ingest

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"time"

	"github.com/0xauditx/trailglass/internal/event"
)

type tailReader struct {
	ctx    context.Context
	f      *os.File
	offset int64
	anchor [32]byte
	length int
}

func (t *tailReader) Read(b []byte) (int, error) {
	if err := t.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := t.f.Read(b)
	t.offset += int64(n)
	if n > 0 {
		t.length = min(n, event.MaxBytes)
		t.anchor = sha256.Sum256(b[n-t.length : n])
	}
	return n, err
}

func (t *tailReader) fingerprint() ([32]byte, error) {
	var b [event.MaxBytes]byte
	n := int64(t.length)
	_, err := t.f.ReadAt(b[:n], t.offset-n)
	return sha256.Sum256(b[:n]), err
}

// Follow drains a renamed inode before switching. A partial record is
// discarded on file replacement, never spliced onto another generation.
func (r Reader) Follow(ctx context.Context, name string, emit func(event.Event) error) (Stats, error) {
	s := r.newStream(emit)
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	var t *tailReader
	defer func() {
		if t != nil {
			t.f.Close()
		}
	}()
	for {
		if t == nil {
			info, err := os.Stat(name)
			if err != nil {
				return s.Stats, err
			}
			if !info.Mode().IsRegular() {
				return s.Stats, errors.New("follow requires a regular file")
			}
			f, err := os.Open(name)
			if err != nil {
				return s.Stats, err
			}
			t = &tailReader{ctx: ctx, f: f}
		}
		info, err := t.f.Stat()
		if err != nil {
			return s.Stats, err
		}
		if !info.Mode().IsRegular() {
			return s.Stats, errors.New("follow requires a regular file")
		}
		if t.offset > 0 {
			sig, err := t.fingerprint()
			if err != nil && err != io.EOF {
				return s.Stats, err
			}
			if info.Size() < t.offset || sig != t.anchor || err == io.EOF {
				if _, err = t.f.Seek(0, io.SeekStart); err != nil {
					return s.Stats, err
				}
				t.offset = 0
				clear(s.line)
				s.line = s.line[:0]
			}
		}
		if err = s.read(t, true); err != nil {
			return s.Stats, err
		}
		current, err := os.Stat(name)
		if err != nil && !os.IsNotExist(err) {
			return s.Stats, err
		}
		if err == nil && !os.SameFile(info, current) {
			if err := t.f.Close(); err != nil {
				return s.Stats, err
			}
			t = nil
			clear(s.line)
			s.line = s.line[:0]
			continue
		}
		select {
		case <-ticker.C:
		case <-ctx.Done():
			return s.Stats, ctx.Err()
		}
	}
}
