package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/0xauditx/trailglass/internal/history"
	"github.com/0xauditx/trailglass/internal/review"
	"github.com/0xauditx/trailglass/internal/rules"
)

func policyCommand(args []string) error {
	if len(args) == 1 && (args[0] == "--help" || args[0] == "-h") {
		fmt.Fprintln(os.Stdout, "Usage: trailglass policy review --history DIR [flags]")
		return flag.ErrHelp
	}
	if len(args) == 0 || args[0] != "review" {
		return invalid
	}
	f := flags("policy review")
	var o review.Options
	f.StringVar(&o.History, "history", "", "directory of Shield budget history (required)")
	f.StringVar(&o.Routes, "routes", "", "override the history routes.json manifest")
	base := f.String("base-dir", "", "baseline rules directory (default captured policy)")
	candidate := f.String("candidate-dir", "", "compare candidate rules with baseline")
	machine := f.Bool("json", false, "write a machine-readable policy review")
	path := f.String("output", "", "new report file (default stdout)")
	block := f.Bool("fail-on-block", false, "exit 3 on any projected block")
	challenge := f.Bool("fail-on-challenge", false, "exit 3 on any projected challenge")
	denial := f.Bool("fail-on-new-denial", false, "exit 3 on newly blocked identities (requires candidate)")
	routeDenial := f.Bool("fail-on-new-route-denial", false, "exit 3 on newly blocked route/identity pairs (requires --candidate-dir)")
	complete := f.Bool("require-complete", false, "exit 3 on incomplete coverage")
	if err := parse(f, args[1:]); err != nil {
		return err
	}
	if o.History == "" || (*denial || *routeDenial) && *candidate == "" {
		return invalid
	}
	for _, src := range []struct {
		path string
		dst  **rules.Snapshot
	}{{*base, &o.Base}, {*candidate, &o.Candidate}} {
		if src.path == "" {
			continue
		}
		pack, err := rules.Load(src.path)
		if err != nil {
			var pe *os.PathError
			if errors.As(err, &pe) {
				return err
			}
			return invalid
		}
		*src.dst = pack
	}
	report, err := review.Run(o)
	if errors.Is(err, history.ErrInvalid) {
		return invalid
	}
	if err != nil {
		return err
	}
	if *machine {
		err = writeJSON(*path, report)
	} else {
		err = output(*path, func(w io.Writer) error { return writeColumns(w, reviewText(report)) })
	}
	if err != nil {
		return err
	}
	impact := &report.Baseline
	if report.Candidate != nil {
		impact = report.Candidate
	}
	if *block && impact.Denials() > 0 || *challenge && impact.Challenged > 0 ||
		*denial && report.NewlyDeniedIdentities > 0 || *routeDenial && report.NewlyDeniedRouteIdentities > 0 ||
		*complete && !report.Coverage.Complete {
		return assertion
	}
	return nil
}

func reviewText(r review.Report) string {
	var w strings.Builder
	fmt.Fprintln(&w, "TRAILGLASS  ·  POLICY REVIEW                                      D10")
	fmt.Fprintln(&w, "\nObserved traffic")
	fmt.Fprintf(&w, "  %d requests   %d responses   %d records   %d bytes\n", r.Observed.Requests, r.Observed.Responses, r.Observed.Records, r.Observed.Bytes)
	fmt.Fprintln(&w, "\nEnforce impact")
	fmt.Fprintf(&w, "  %-31s %16s", "Requests", "Baseline")
	if r.Candidate != nil {
		fmt.Fprintf(&w, " %16s", "Candidate")
	}
	fmt.Fprintln(&w)
	row := func(label string, get func(review.Impact) int64) {
		fmt.Fprintf(&w, "  %-31s %16d", label, get(r.Baseline))
		if r.Candidate != nil {
			fmt.Fprintf(&w, " %16d", get(*r.Candidate))
		}
		fmt.Fprintln(&w)
	}
	row("Allowed", func(v review.Impact) int64 { return int64(v.Allowed) })
	row("  With warning", func(v review.Impact) int64 { return int64(v.Warnings) })
	row("Challenged", func(v review.Impact) int64 { return int64(v.Challenged) })
	row("Route limited", func(v review.Impact) int64 { return int64(v.RouteLimited) })
	row("Identity blocked", func(v review.Impact) int64 { return int64(v.IdentityBlocked) })
	row("  Across routes", func(v review.Impact) int64 { return int64(v.CrossRouteDenials) })
	row("Budget reached (observations)", func(v review.Impact) int64 { return int64(v.BudgetReached) })
	row("Affected identities", func(v review.Impact) int64 { return int64(v.AffectedIdentities) })
	row("Records permitted", func(v review.Impact) int64 { return v.Records })
	row("Bytes permitted", func(v review.Impact) int64 { return v.Bytes })
	affectedRoutes(&w, r.Routes)
	fmt.Fprintln(&w, "\nPolicy changes")
	switch {
	case r.Candidate == nil:
		fmt.Fprintln(&w, "  Baseline only.")
	case len(r.Changes) == 0:
		fmt.Fprintln(&w, "  No D10 changes.")
	default:
		for _, c := range r.Changes {
			fmt.Fprintf(&w, "  %s   %s → %s", c.Field, c.Before, c.After)
			if c.Prefix != "" {
				fmt.Fprintf(&w, "   %s", c.Prefix)
			}
			fmt.Fprintln(&w)
		}
	}
	fmt.Fprintln(&w, "\nExposure trade-off")
	if r.Candidate != nil {
		fmt.Fprintf(&w, "  %d newly blocked identities\n  %d newly blocked route/identity pairs\n", r.NewlyDeniedIdentities, r.NewlyDeniedRouteIdentities)
		fmt.Fprintf(&w, "  Candidate additionally permits %d records and %d bytes.\n", r.AdditionalRecords, r.AdditionalBytes)
	} else {
		fmt.Fprintln(&w, "  Supply --candidate-dir to compare exposure.")
	}
	c := r.Coverage
	fmt.Fprintln(&w, "\nVerification")
	if c.Complete {
		fmt.Fprintln(&w, "  Complete coverage.")
	} else {
		fmt.Fprintln(&w, "  Incomplete coverage.")
		for _, reason := range c.Reasons {
			fmt.Fprintln(&w, "  ·", strings.ReplaceAll(reason, "_", " "))
		}
		if slices.Contains(c.Reasons, "unresolved_route_override") {
			fmt.Fprintln(&w, "  Set --route-templates on init or shield, or supply --routes to review.")
		}
	}
	fmt.Fprintf(&w, "  %d dropped events   %d unmapped requests   %d missing responses\n", c.Dropped, c.Unmapped, c.Missing)
	fmt.Fprintln(&w, "\nDry run only. No policy or live state changed.")
	return w.String()
}

func affectedRoutes(w *strings.Builder, routes []review.RouteImpact) {
	fmt.Fprintln(w, "\nAffected routes")
	const row = "  %-27s %8s %9s %11s %13s\n"
	shown := 0
	for _, route := range routes {
		base, candidate := route.Baseline, route.Candidate
		if base.Denials() == 0 && (candidate == nil || *candidate == base) {
			continue
		}
		if shown == 10 {
			fmt.Fprintln(w, "  Showing 10 affected routes. Use --json for the full list.")
			return
		}
		if shown == 0 {
			fmt.Fprintln(w, "  Denials by policy, newly denied identities and extra permitted records")
			fmt.Fprintf(w, row, "Route", "Baseline", "Candidate", "New IDs", "Extra records")
		}
		label := route.RouteTemplate
		if route.MappingSource == history.Unmapped {
			label += " " + route.RouteID[:min(12, len(route.RouteID))]
		}
		if utf8.RuneCountInString(label) > 27 {
			fmt.Fprintf(w, "  %s\n", label)
			label = ""
		}
		denials, newly, extra := "-", "-", "-"
		if candidate != nil {
			denials = strconv.Itoa(candidate.Denials())
			newly = strconv.Itoa(route.NewlyDeniedIdentities)
			extra = strconv.FormatInt(route.AdditionalRecords, 10)
		}
		fmt.Fprintf(w, row, label, strconv.Itoa(base.Denials()), denials, newly, extra)
		shown++
	}
	if shown == 0 {
		fmt.Fprintln(w, "  No denials or changes.")
	}
}
