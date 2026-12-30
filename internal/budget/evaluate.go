package budget

import (
	"strings"
	"time"

	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/rules"
	"github.com/0xauditx/trailglass/internal/state"
)

type Facts struct {
	Method               string `json:"method"`
	PaginationStep       string `json:"pagination_step_ref,omitempty"`
	PageSize             int    `json:"page_size"`
	BrowserNavigation    bool   `json:"browser_navigation"`
	Eligible             bool   `json:"challenge_eligible"`
	PoWPassed            bool   `json:"pow_passed"`
	GraphQLIntrospection bool   `json:"graphql_introspection"`
	GraphQLAliases       int    `json:"graphql_aliases"`
	API                  bool   `json:"api"`
	MCPExport            bool   `json:"mcp_export,omitempty"`
	MCPControl           bool   `json:"mcp_control,omitempty"`
	MCPNonExport         bool   `json:"mcp_non_export,omitempty"`
}

type BudgetKind string

const (
	BudgetRecords         BudgetKind = "records"
	BudgetBytes           BudgetKind = "bytes"
	BudgetPages           BudgetKind = "pages"
	BudgetInflight        BudgetKind = "inflight"
	BudgetRequestTooLarge BudgetKind = "request_too_large"
)

// BudgetDenial is populated only for route-scoped export limits.
type BudgetDenial struct {
	Kind       BudgetKind
	RetryAfter time.Duration
	Scope      string
}

func (b *BudgetDenial) Include(kind BudgetKind, wait time.Duration) {
	if b.Kind == BudgetRequestTooLarge {
		return
	}
	switch kind {
	case BudgetRequestTooLarge:
		wait = 0
	case BudgetInflight:
		wait = time.Second
	default:
		wait = (1 + (max(time.Second, wait)-1)/time.Second) * time.Second
	}
	if kind == BudgetRequestTooLarge || wait > b.RetryAfter {
		*b = BudgetDenial{Kind: kind, Scope: "route", RetryAfter: wait}
	}
}

func EffectiveLimitsForRoute(route string, e rules.ExfilBudget) (string, rules.Limits) {
	limits, longest := e.Limits, ""
	for _, o := range e.RouteOverrides {
		if len(o.PathPrefix) > len(longest) && strings.HasPrefix(route, o.PathPrefix) {
			limits, longest = o.Limits, o.PathPrefix
		}
	}
	return longest, limits
}

func (r Facts) GraphQLReason(e rules.ExfilBudget) string {
	if r.GraphQLIntrospection && e.GraphQLBlockIntrospection || r.GraphQLAliases > 2*e.GraphQLMaxAliases {
		return enforce.GraphQLBlock
	}
	if r.GraphQLIntrospection || r.GraphQLAliases > e.GraphQLMaxAliases {
		return enforce.GraphQLAbuse
	}
	return ""
}

func (r Facts) Advisory(e rules.ExfilBudget) bool {
	return e.APIWarning == "observe" && !(r.Method == "GET" && r.BrowserNavigation)
}

// Only a hard route limit populates BudgetDenial. Warnings and identity
// restrictions still carry the unit that triggered the decision.
type Signal struct {
	BudgetDenial
	Unit BudgetKind
}

// Evaluate advances one client/route sliding window. A nil window is
// allocated only on a metered observation. Response facts have no page step.
func Evaluate(windows *state.Cache[*RouteWindow], key state.Key, r Facts, l rules.Limits, e rules.ExfilBudget, now time.Time, records int, used, observed int64) (string, Signal) {
	var denial Signal
	graphql := r.GraphQLReason(e)
	if graphql == enforce.GraphQLBlock {
		return graphql, denial
	}
	route := e.BlockScope == "route"
	if route && r.PageSize > l.BlockRecords {
		denial.Include(BudgetRequestTooLarge, 0)
		return enforce.ExfilBlock, denial
	}
	// Discovery and initialization must still work after a base-route
	// export (e.g. resources/read or a batch) exhausts its budget.
	if route && r.MCPNonExport && r.MCPControl {
		return graphql, denial
	}
	w, _ := windows.Get(key)
	if w == nil {
		if r.PaginationStep == "" && records <= 0 && used <= 0 && (observed <= 0 || l.BlockBytes == 0) {
			return graphql, denial
		}
		w = new(RouteWindow)
	}
	window := time.Duration(e.Window)
	cut := now.Add(-window)
	total := w.records.Count(records, l.BlockRecords, now, cut)
	var bytes int64
	if l.BlockBytes > 0 {
		bytes = w.bytes.Count64(observed, l.BlockBytes, now, cut)
	}

	windows.Put(key, w, now.Add(window))
	var pages int
	if route {
		// Once the page threshold is reached, retries (including the
		// oldest page itself) must not move the recovery deadline.
		pages = w.pages.Track("", now, cut, l.BlockPages)
		if total >= int64(l.BlockRecords) {
			denial.Include(BudgetRecords, w.records.samples[0].at.Sub(cut))
		}
		if l.BlockBytes > 0 && bytes >= l.BlockBytes {
			denial.Include(BudgetBytes, w.bytes.samples[0].at.Sub(cut))
		}
		if denial.Kind == "" && pages < l.BlockPages && r.PaginationStep != "" {
			pages = w.pages.Track(r.PaginationStep, now, cut, l.BlockPages)
		}
		if pages >= l.BlockPages {
			denial.Include(BudgetPages, w.pages.order.Front().Value.(seen[string]).at.Sub(cut))
		}
		if denial.Kind != "" {
			return enforce.ExfilBlock, denial
		}
	} else {
		pages = w.pages.Track(r.PaginationStep, now, cut, l.BlockPages)
	}
	total = max(total, used)
	switch {
	case pages >= l.BlockPages:
		return enforce.ExfilBlock, Signal{Unit: BudgetPages}
	case total >= int64(l.BlockRecords):
		return enforce.ExfilBlock, Signal{Unit: BudgetRecords}
	case l.BlockBytes > 0 && bytes >= l.BlockBytes:
		return enforce.ExfilBlock, Signal{Unit: BudgetBytes}
	case graphql != "":
		return graphql, denial
	case pages >= l.ChallengePages:
		return enforce.ExfilChallenge, Signal{Unit: BudgetPages}
	case total >= int64(l.ChallengeRecords):
		return enforce.ExfilChallenge, Signal{Unit: BudgetRecords}
	case l.ChallengeBytes > 0 && bytes >= l.ChallengeBytes:
		return enforce.ExfilChallenge, Signal{Unit: BudgetBytes}
	}
	return graphql, denial
}
