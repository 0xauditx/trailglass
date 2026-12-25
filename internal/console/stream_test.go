package console

import (
	"context"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/0xauditx/trailglass/internal/observability"
)

type streamRecorder struct {
	*httptest.ResponseRecorder
	deadlines []time.Time
}

func (w *streamRecorder) SetWriteDeadline(at time.Time) error {
	w.deadlines = append(w.deadlines, at)
	return nil
}

func TestStreamClearsDeadlineAfterFlush(t *testing.T) {
	s, err := New("", new(observability.Metrics))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	w := &streamRecorder{ResponseRecorder: httptest.NewRecorder()}
	s.HTTP.Handler.ServeHTTP(w, httptest.NewRequestWithContext(ctx, "GET", "/api/events", nil))
	if !w.Flushed || len(w.deadlines) != 2 || w.deadlines[0].IsZero() || !w.deadlines[1].IsZero() {
		t.Fatal("expected one bounded flush followed by a cleared deadline")
	}
}
