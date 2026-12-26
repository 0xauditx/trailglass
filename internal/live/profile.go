package live

import (
	"hash/maphash"
	"math"
	"path"
	"slices"
	"strings"
	"time"
	"unicode"
)

const (
	profileRoutes  = 512
	profileWindows = 256
	profilePages   = 256
)

type ProfileSnapshot struct {
	Routes []RouteProfile `json:"routes"`
}

type RouteProfile struct {
	RouteTemplate      string `json:"route_template"`
	Samples            int    `json:"samples"`
	P50Records         int    `json:"p50_records"`
	P95Records         int    `json:"p95_records"`
	P99Records         int    `json:"p99_records"`
	MaxRecords         int    `json:"max_records"`
	P95Pages           int    `json:"p95_pages"`
	MaxPages           int    `json:"max_pages"`
	CompleteResponses  uint64 `json:"complete_responses"`
	TruncatedResponses uint64 `json:"truncated_responses"`
	P95Bytes           int64  `json:"p95_bytes"`
	MaxBytes           int64  `json:"max_bytes"`
	SkippedResponses   uint64 `json:"skipped_responses"`
}

type profileWindow struct {
	scope     uint64
	until     time.Time
	records   int
	bytes     int64
	inspected bool
	pages     map[uint64]struct{}
}

type baseline struct {
	windows                      []profileWindow
	current                      map[uint64]int
	next                         int
	complete, truncated, skipped uint64
}

type profiler struct {
	routes map[string]*baseline
	order  []string
	next   int
	window time.Duration
}

// Never fall back to RawPath. Reject malformed templates and obvious inline
// identifiers before retaining a label or exporting it to the console.
func validTemplate(route string) bool {
	if len(route) > 1024 || !strings.HasPrefix(route, "/") || path.Clean(route) != route ||
		strings.ContainsAny(route, "?#%@\\") || strings.IndexFunc(route, func(r rune) bool { return unicode.IsControl(r) || unicode.IsSpace(r) }) >= 0 {
		return false
	}
	for part := range strings.SplitSeq(route, "/") {
		if objectPattern.MatchString(part) {
			return false
		}
	}
	return true
}

func (p *profiler) observe(r ResponseFacts, scope string, now time.Time, window time.Duration, seed maphash.Seed) {
	if r.Status < 200 || r.Status >= 300 || r.TrustedViolation || r.excludeProfile || r.RecordCount < 0 || r.BytesObserved < 0 {
		return
	}
	if p.window != window {
		*p = profiler{routes: make(map[string]*baseline), window: window}
	}
	route := r.RouteTemplate
	b := p.routes[route]
	if b == nil {
		if !validTemplate(route) {
			return
		}
		route = strings.Clone(route)
		if len(p.order) == profileRoutes {
			delete(p.routes, p.order[p.next])
			p.order[p.next] = route
			p.next = (p.next + 1) % profileRoutes
		} else {
			p.order = append(p.order, route)
		}
		b = &baseline{current: make(map[uint64]int)}
		p.routes[route] = b
	}
	switch {
	case r.SkippedReason != "":
		b.skipped++
		if r.BytesObserved == 0 {
			return
		}
	case r.Truncated:
		b.truncated++
	default:
		b.complete++
	}
	// Fixed windows start at the first successful observation, as in the
	// shared budget store. Totals increase monotonically up to window expiry.
	id := maphash.String(seed, r.Tenant+"\x00"+scope)
	i, ok := b.current[id]
	if !ok || !now.Before(b.windows[i].until) {
		i = b.next
		b.next = (i + 1) % profileWindows
		if i == len(b.windows) {
			b.windows = append(b.windows, profileWindow{})
		} else if old := b.windows[i].scope; b.current[old] == i {
			delete(b.current, old)
		}
		b.windows[i] = profileWindow{scope: id, until: now.Add(window)}
		b.current[id] = i
	}
	s := &b.windows[i]
	s.bytes += min(r.BytesObserved, math.MaxInt64-s.bytes)
	if r.SkippedReason != "" {
		return
	}
	s.inspected = true
	s.records += r.RecordCount
	if r.paginationStep != "" && len(s.pages) < profilePages {
		if s.pages == nil {
			s.pages = make(map[uint64]struct{})
		}
		s.pages[maphash.String(seed, r.paginationStep)] = struct{}{}
	}
}

type profileCounts struct {
	records, pages               []int
	bytes                        []int64
	complete, truncated, skipped uint64
}

// Only copy counts on the worker. Sorting and merging run on the reader.
func (p *profiler) counts() map[string]profileCounts {
	out := make(map[string]profileCounts, len(p.routes))
	for route, b := range p.routes {
		n := len(b.windows)
		x := profileCounts{
			records: make([]int, 0, n), pages: make([]int, 0, n), bytes: make([]int64, n),
			complete: b.complete, truncated: b.truncated, skipped: b.skipped,
		}
		for i, w := range b.windows {
			x.bytes[i] = w.bytes
			if w.inspected {
				x.records = append(x.records, w.records)
				x.pages = append(x.pages, len(w.pages))
			}
		}
		out[route] = x
	}
	return out
}

func (c *Coordinator) Profile() ProfileSnapshot {
	s := ProfileSnapshot{Routes: []RouteProfile{}}
	all := make(map[string]profileCounts)
	for _, ch := range c.shards {
		out := make(chan map[string]profileCounts, 1)
		select {
		case ch <- job{profile: out}:
		case <-c.stop:
			return s
		}
		select {
		case <-c.stop:
			return s
		case part := <-out:
			for route, x := range part {
				if prev, ok := all[route]; ok {
					x.records = append(x.records, prev.records...)
					x.pages = append(x.pages, prev.pages...)
					x.bytes = append(x.bytes, prev.bytes...)
					x.complete += prev.complete
					x.truncated += prev.truncated
					x.skipped += prev.skipped
				}
				all[route] = x
			}
		}
	}
	for route, x := range all {
		n := len(x.records)
		r := RouteProfile{RouteTemplate: route, Samples: n, SkippedResponses: x.skipped,
			CompleteResponses: x.complete, TruncatedResponses: x.truncated}
		if m := len(x.bytes); m > 0 {
			slices.Sort(x.bytes)
			r.P95Bytes = x.bytes[(95*m-1)/100]
			r.MaxBytes = x.bytes[m-1]
		}
		if n > 0 {
			slices.Sort(x.records)
			slices.Sort(x.pages)
			// Nearest rank, with a zero-based index.
			r.P50Records = x.records[(50*n-1)/100]
			r.P95Records = x.records[(95*n-1)/100]
			r.P99Records = x.records[(99*n-1)/100]
			r.MaxRecords = x.records[n-1]
			r.P95Pages = x.pages[(95*n-1)/100]
			r.MaxPages = x.pages[n-1]
		}
		s.Routes = append(s.Routes, r)
	}
	slices.SortFunc(s.Routes, func(a, b RouteProfile) int { return strings.Compare(a.RouteTemplate, b.RouteTemplate) })
	return s
}
