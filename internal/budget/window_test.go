package budget

import (
	"testing"
	"time"
)

func TestD10ByteWindowExpiryAndOverflow(t *testing.T) {
	var v Volume
	start := time.Now()
	for _, tc := range []struct {
		sec       int
		add, want int64
	}{
		{0, 70, 70}, {1, 80, 150}, {2, 80, 200}, {60, 0, 160}, {61, 0, 80}, {62, 0, 0},
	} {
		now := start.Add(time.Duration(tc.sec) * time.Second)
		if got := v.Count64(tc.add, 200, now, now.Add(-time.Minute)); got != tc.want {
			t.Fatal(tc, got)
		}
	}
	const limit = 1<<63 - 1
	for _, n := range []int64{limit - 1, limit - 1} {
		v.Count64(n, limit, start, start.Add(-time.Minute))
	}
	if v.total != limit {
		t.Fatal(v.total)
	}
}
