// Package review replays D10 metering facts locally. It never contacts an
// upstream, writes restrictions or imports the live store's leases.
package review

import (
	"cmp"
	"fmt"
	"maps"
	"slices"

	"github.com/0xauditx/trailglass/internal/budget"
	"github.com/0xauditx/trailglass/internal/history"
	"github.com/0xauditx/trailglass/internal/rules"
)

type DenialRegression struct {
	NetDenials                 int `json:"net_denials"`
	IncreasedDenials           int `json:"increased_denials"`
	IncreasedIdentityBlocks    int `json:"increased_identity_blocks"`
	IncreasedCrossRouteDenials int `json:"increased_cross_route_denials"`
	RegressedPairs             int `json:"regressed_pairs"`
}

type ReportRegression struct {
	DenialRegression
	RegressedRoutes int `json:"regressed_routes"`
}

func (r *ReportRegression) add(route DenialRegression) {
	r.NetDenials += route.NetDenials
	r.IncreasedDenials += route.IncreasedDenials
	r.IncreasedIdentityBlocks += route.IncreasedIdentityBlocks
	r.IncreasedCrossRouteDenials += route.IncreasedCrossRouteDenials
	r.RegressedPairs += route.RegressedPairs
	if route.RegressedPairs > 0 {
		r.RegressedRoutes++
	}
}

type Report struct {
	Version                    string            `json:"schema_version"`
	Observed                   Observed          `json:"observed"`
	Baseline                   Impact            `json:"baseline"`
	Candidate                  *Impact           `json:"candidate,omitempty"`
	DenialRegression           *ReportRegression `json:"denial_regression,omitempty"`
	Changes                    []Change          `json:"policy_changes"`
	NewlyDeniedIdentities      int               `json:"newly_denied_identities"`
	NewlyDeniedRouteIdentities int               `json:"newly_denied_route_identities"`
	Routes                     []RouteImpact     `json:"routes"`
	AdditionalRecords          int64             `json:"additional_records_permitted"`
	AdditionalBytes            int64             `json:"additional_bytes_permitted"`
	Coverage                   Coverage          `json:"coverage"`
}

type RouteImpact struct {
	RouteID               string            `json:"route_id"`
	RouteTemplate         string            `json:"route_template"`
	MappingSource         string            `json:"mapping_source"`
	ObservedRequests      int               `json:"observed_requests"`
	Baseline              Impact            `json:"baseline"`
	Candidate             *Impact           `json:"candidate,omitempty"`
	DenialRegression      *DenialRegression `json:"denial_regression,omitempty"`
	NewlyDeniedIdentities int               `json:"newly_denied_identities"`
	AdditionalRecords     int64             `json:"additional_records_permitted"`
	AdditionalBytes       int64             `json:"additional_bytes_permitted"`
}

func (m Impact) Denials() int { return m.RouteLimited + m.IdentityBlocked }

func (r RouteImpact) peakDenials() int {
	if r.Candidate == nil {
		return r.Baseline.Denials()
	}
	return max(r.Baseline.Denials(), r.Candidate.Denials())
}

func compareRoutes(a, b RouteImpact) int {
	return cmp.Or(cmp.Compare(b.peakDenials(), a.peakDenials()),
		cmp.Compare(b.NewlyDeniedIdentities, a.NewlyDeniedIdentities),
		cmp.Compare(a.RouteTemplate, b.RouteTemplate), cmp.Compare(a.RouteID, b.RouteID))
}

type Observed struct {
	Requests  int   `json:"requests"`
	Responses int   `json:"responses"`
	Records   int64 `json:"records"`
	Bytes     int64 `json:"bytes"`
}

type Impact struct {
	Requests           int   `json:"requests"`
	Allowed            int   `json:"allowed"`
	Warnings           int   `json:"warnings"`
	Challenged         int   `json:"challenged"`
	RouteLimited       int   `json:"route_limited"`
	IdentityBlocked    int   `json:"identity_blocked"`
	CrossRouteDenials  int   `json:"cross_route_denials"`
	BudgetReached      int   `json:"budget_reached"`
	AffectedIdentities int   `json:"affected_identities"`
	Records            int64 `json:"records_permitted"`
	Bytes              int64 `json:"bytes_permitted"`
}

type Coverage struct {
	RouteAllowanceRequests int      `json:"route_allowance_requests"`
	Complete               bool     `json:"complete"`
	Dropped                uint64   `json:"dropped_events"`
	Unmapped               int      `json:"unmapped_requests"`
	Missing                int      `json:"missing_responses"`
	Reasons                []string `json:"reasons"`
}

func (c *Coverage) incomplete(reason string) {
	c.Complete = false
	if !slices.Contains(c.Reasons, reason) {
		c.Reasons = append(c.Reasons, reason)
	}
}

type Change struct {
	Field  string `json:"field"`
	Prefix string `json:"path_prefix,omitempty"`
	Before string `json:"before"`
	After  string `json:"after"`
}

// Compare effective limits, ignoring file metadata and override ordering.
// Adding a first matching prefix also enables fixed-window metering.
func diff(a, b history.Policy) []Change {
	out := []Change{}
	add := func(prefix, field string, x, y any) {
		if x != y {
			out = append(out, Change{field, prefix, fmt.Sprint(x), fmt.Sprint(y)})
		}
	}
	limits := func(prefix string, x, y rules.Limits) {
		add(prefix, "challenge_records", x.ChallengeRecords, y.ChallengeRecords)
		add(prefix, "block_records", x.BlockRecords, y.BlockRecords)
		add(prefix, "challenge_bytes", x.ChallengeBytes, y.ChallengeBytes)
		add(prefix, "block_bytes", x.BlockBytes, y.BlockBytes)
		add(prefix, "challenge_pages", x.ChallengePages, y.ChallengePages)
		add(prefix, "block_pages", x.BlockPages, y.BlockPages)
	}
	add("", "window", a.Window, b.Window)
	add("", "block_scope", a.BlockScope, b.BlockScope)
	add("", "api_warning", a.APIWarning, b.APIWarning)
	add("", "max_inflight_per_scope", a.MaxInflight, b.MaxInflight)
	add("", "graphql_block_introspection", a.GraphQLBlock, b.GraphQLBlock)
	add("", "graphql_max_aliases", a.GraphQLMaxAliases, b.GraphQLMaxAliases)
	if a.CollectionHash != b.CollectionHash {
		add("", "collection_keys", "captured", "changed")
	}
	if a.ExemptionHash != b.ExemptionHash {
		add("", "exemptions", "baseline", "changed")
	}
	limits("", a.Limits, b.Limits)
	prefixes := map[string]bool{}
	for _, p := range []history.Policy{a, b} {
		for _, o := range p.Overrides {
			prefixes[o.PathPrefix] = true
		}
	}
	for _, p := range slices.Sorted(maps.Keys(prefixes)) {
		x, l := budget.EffectiveLimitsForRoute(p, a.Budget())
		y, r := budget.EffectiveLimitsForRoute(p, b.Budget())
		add(p, "route_override", x != "", y != "")
		limits(p, l, r)
	}
	return out
}
