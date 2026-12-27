package live

import (
	"cmp"
	"crypto/rand"
	"math"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/evidence"
	"github.com/0xauditx/trailglass/internal/rules"
)

type BudgetDecision struct {
	At          time.Time      `json:"at"`
	Mode        enforce.Mode   `json:"mode"`
	Action      enforce.Action `json:"action"`
	WouldAction enforce.Action `json:"would_action"`
	DetectorID  string         `json:"detector_id"`
}

type BudgetRow struct {
	RouteTemplate      string          `json:"route_template"`
	Scope              enforce.Scope   `json:"scope"`
	ClientRef          string          `json:"client_ref"`
	RecordsObserved    int64           `json:"records_observed"`
	BytesObserved      int64           `json:"bytes_observed"`
	ChallengeRecords   int             `json:"challenge_records"`
	BlockRecords       int             `json:"block_records"`
	ChallengeBytes     int64           `json:"challenge_bytes"`
	BlockBytes         int64           `json:"block_bytes"`
	CompleteResponses  uint64          `json:"complete_responses"`
	TruncatedResponses uint64          `json:"truncated_responses"`
	SkippedResponses   uint64          `json:"skipped_responses"`
	LastSeen           time.Time       `json:"last_seen"`
	LastDecision       *BudgetDecision `json:"last_decision,omitempty"`
	Incomplete         bool            `json:"incomplete"`
}

type BudgetSnapshot struct {
	ObservedAt     time.Time   `json:"observed_at"`
	RulesHash      string      `json:"rules_hash"`
	WindowMS       int64       `json:"window_ms"`
	Rows           []BudgetRow `json:"rows"`
	Limited        bool        `json:"limited"`
	DroppedUpdates uint64      `json:"dropped_updates"`
}

const (
	budgetCapacity    = 256
	budgetResultLimit = 64
)

type budgetKey struct {
	target enforce.Target
	route  string
}

type budgetSample struct {
	at                 time.Time
	records, bytes     int64
	truncated, skipped bool
}

type budgetUpdate struct {
	revision uint64
	key      budgetKey
	hash     string
	decision BudgetDecision
	sample   budgetSample
	limits   rules.Limits
	reply    chan BudgetSnapshot
}

type budgetWindow struct {
	row      BudgetRow
	decision BudgetDecision
	samples  [128]budgetSample
	next     int
	lostAt   time.Time
}

// A single owner manages the rolling windows. Only readers wait on the FIFO.
type budgetView struct {
	revision atomic.Uint64
	updates  chan budgetUpdate
	dropped  atomic.Uint64
	salt     string
	hash     string
	policy   rules.ExfilBudget
	rows     map[budgetKey]*budgetWindow
}

// EnableBudgetView starts collecting from this point forward. It is safe to
// call repeatedly, including while the coordinator is shutting down.
func (c *Coordinator) EnableBudgetView() {
	c.viewOnce.Do(func() {
		v := &budgetView{updates: make(chan budgetUpdate, 256), salt: rand.Text()}
		c.wg.Add(1)
		c.view.Store(v)
		go v.run(c)
	})
}

func (v *budgetView) run(c *Coordinator) {
	defer c.wg.Done()
	var revision uint64
	for {
		select {
		case <-c.stop:
			return
		case u := <-v.updates:
			current := v.revision.Load()
			pack := c.Rules()
			if current != revision || v.hash != pack.Hash() {
				revision = current
				// Cache one policy copy per revision for decision-only rows.
				v.hash, v.policy = pack.Hash(), pack.DetectorRules().ExfilBudget
				v.rows = make(map[budgetKey]*budgetWindow, budgetCapacity)
			}
			if u.reply != nil {
				u.reply <- v.snapshot(time.Now().UTC())
			} else if u.revision == revision && u.hash == v.hash {
				v.apply(u)
			}
		}
	}
}

func (c *Coordinator) Budgets() BudgetSnapshot {
	if v := c.view.Load(); v != nil {
		reply := make(chan BudgetSnapshot, 1)
		select {
		case v.updates <- budgetUpdate{reply: reply}:
			select {
			case s := <-reply:
				return s
			case <-c.stop:
			}
		case <-c.stop:
		}
	}
	pack := c.Rules()
	return BudgetSnapshot{
		ObservedAt: time.Now().UTC(), RulesHash: pack.Hash(),
		WindowMS: time.Duration(pack.DetectorRules().ExfilBudget.Window).Milliseconds(),
		Rows:     []BudgetRow{},
	}
}

func (v *budgetView) offer(u budgetUpdate) {
	if u.key.target.Ref == "" || u.key.route == "" || len(u.key.route) > 1024 {
		return
	}
	u.revision = v.revision.Load()
	select {
	case v.updates <- u:
	default:
		v.dropped.Add(1)
	}
}

func (c *Coordinator) budgetDecision(r *RequestFacts, d *Decision) {
	v := c.view.Load()
	if v == nil || r.WorkloadClass == "authorized_batch" || r.exempts("D10") || c.exempt(*r) {
		return
	}
	v.offer(budgetUpdate{key: budgetKey{r.target(), r.RouteTemplate}, hash: r.pack.Hash(),
		decision: BudgetDecision{At: d.DecidedAt, Mode: d.Mode, Action: d.Action, WouldAction: d.WouldAction, DetectorID: d.DetectorID}})
}

func (c *Coordinator) budgetResponse(client *RequestFacts, r *ResponseFacts, now time.Time, pack *rules.Snapshot, e *rules.ExfilBudget) {
	if v := c.view.Load(); v != nil {
		v.offer(budgetUpdate{key: budgetKey{client.target(), r.RouteTemplate}, hash: pack.Hash(), limits: limitsFor(r.RouteTemplate, *e),
			sample: budgetSample{at: now, records: int64(max(0, r.RecordCount)), bytes: max(0, r.BytesObserved),
				truncated: r.Truncated, skipped: r.SkippedReason != "" || r.RecordCount < 0 || r.BytesObserved < 0}})
	}
}

func budgetTemplate(route string) bool {
	if !validTemplate(route) {
		return false
	}
	for part := range strings.SplitSeq(route, "/") {
		if strings.ContainsAny(part, ".:") {
			if _, err := netip.ParseAddrPort(part); err == nil {
				return false
			}
			if _, err := netip.ParseAddr(strings.Trim(part, "[]")); err == nil {
				return false
			}
		}
	}
	return true
}

func (v *budgetView) apply(u budgetUpdate) {
	at := u.sample.at
	if at.IsZero() {
		at = u.decision.At
	}
	w := v.rows[u.key]
	if w == nil {
		if !budgetTemplate(u.key.route) {
			return
		}
		if len(v.rows) == budgetCapacity {
			var oldest budgetKey
			for k, x := range v.rows {
				if w == nil || x.row.LastSeen.Before(w.row.LastSeen) {
					oldest, w = k, x
				}
			}
			delete(v.rows, oldest)
			*w = budgetWindow{}
		} else {
			w = new(budgetWindow)
		}
		l := u.limits
		if u.sample.at.IsZero() {
			l = limitsFor(u.key.route, v.policy)
		}
		k := u.key.target
		u.key.route = strings.Clone(u.key.route)
		w.row = BudgetRow{Scope: k.Scope, RouteTemplate: u.key.route,
			ClientRef:        evidence.ID(v.salt, k.Tenant, string(k.Scope), k.Ref),
			ChallengeRecords: l.ChallengeRecords, BlockRecords: l.BlockRecords, ChallengeBytes: l.ChallengeBytes, BlockBytes: l.BlockBytes}
		v.rows[u.key] = w
	}
	if at.After(w.row.LastSeen) {
		w.row.LastSeen = at
	}
	if u.sample.at.IsZero() {
		if at.After(w.decision.At) {
			w.decision = u.decision
		}
		return
	}
	// Decisions never consume response slots. Track the newest displaced
	// observation so the incomplete flag clears exactly when it expires.
	if old := w.samples[w.next].at; old.After(w.lostAt) {
		w.lostAt = old
	}
	w.samples[w.next] = u.sample
	w.next = (w.next + 1) % len(w.samples)
}

func (w *budgetWindow) read(cut time.Time) BudgetRow {
	r := w.row
	if w.decision.At.After(cut) {
		d := w.decision
		r.LastDecision = &d
	}
	r.Incomplete = w.lostAt.After(cut)
	for _, s := range w.samples {
		if !s.at.After(cut) {
			continue
		}
		r.RecordsObserved += min(s.records, math.MaxInt64-r.RecordsObserved)
		r.BytesObserved += min(s.bytes, math.MaxInt64-r.BytesObserved)
		switch {
		case s.skipped:
			r.SkippedResponses++
		case s.truncated:
			r.TruncatedResponses++
		case s.records > 0 || s.bytes > 0:
			r.CompleteResponses++
		default:
			// An adapter may report only a status, with no inspection facts.
			r.Incomplete = true
		}
	}
	return r
}

func (r BudgetRow) ratio() float64 {
	ratio := float64(r.RecordsObserved) / float64(r.BlockRecords)
	if r.BlockBytes > 0 {
		ratio = max(ratio, float64(r.BytesObserved)/float64(r.BlockBytes))
	}
	return ratio
}

func (r BudgetRow) urgency() int {
	var would enforce.Action
	if r.LastDecision != nil {
		would = r.LastDecision.WouldAction
	}
	if would == enforce.ActionBlock || r.ratio() >= 1 {
		return 2
	}
	if would == enforce.ActionChallenge || r.RecordsObserved >= int64(r.ChallengeRecords) || r.ChallengeBytes > 0 && r.BytesObserved >= r.ChallengeBytes {
		return 1
	}
	return 0
}

func (v *budgetView) snapshot(now time.Time) BudgetSnapshot {
	window := time.Duration(v.policy.Window)
	s := BudgetSnapshot{
		ObservedAt: now, RulesHash: v.hash, WindowMS: window.Milliseconds(),
		DroppedUpdates: v.dropped.Load(), Rows: make([]BudgetRow, 0, len(v.rows)),
	}
	cut := now.Add(-window)
	for k, w := range v.rows {
		if !w.row.LastSeen.After(cut) {
			delete(v.rows, k)
			continue
		}
		s.Rows = append(s.Rows, w.read(cut))
	}
	slices.SortFunc(s.Rows, func(a, b BudgetRow) int {
		return cmp.Or(
			cmp.Compare(b.urgency(), a.urgency()),
			cmp.Compare(b.ratio(), a.ratio()),
			b.LastSeen.Compare(a.LastSeen),
			strings.Compare(a.ClientRef, b.ClientRef),
			strings.Compare(a.RouteTemplate, b.RouteTemplate),
		)
	})
	if len(s.Rows) > budgetResultLimit {
		s.Limited = true
		s.Rows = s.Rows[:budgetResultLimit:budgetResultLimit]
	}
	return s
}
