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

type reviewGate struct {
	flag            string
	enabled, failed bool
}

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
	markdown := f.Bool("markdown", false, "write GitHub-flavored Markdown (mutually exclusive with --json)")
	path := f.String("output", "", "new report file (default stdout)")
	block := f.Bool("fail-on-block", false, "exit 3 on any projected block")
	challenge := f.Bool("fail-on-challenge", false, "exit 3 on any projected challenge")
	denial := f.Bool("fail-on-new-denial", false, "exit 3 on newly blocked identities (requires candidate)")
	routeDenial := f.Bool("fail-on-new-route-denial", false, "exit 3 on newly blocked route/identity pairs (requires --candidate-dir)")
	complete := f.Bool("require-complete", false, "exit 3 on incomplete coverage")
	if err := parse(f, args[1:]); err != nil {
		return err
	}
	if o.History == "" || *machine && *markdown || (*denial || *routeDenial) && *candidate == "" {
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
	impact := &report.Baseline
	if report.Candidate != nil {
		impact = report.Candidate
	}
	gates := []reviewGate{
		{"--fail-on-block", *block, impact.Denials() > 0},
		{"--fail-on-challenge", *challenge, impact.Challenged > 0},
		{"--fail-on-new-denial", *denial, report.NewlyDeniedIdentities > 0},
		{"--fail-on-new-route-denial", *routeDenial, report.NewlyDeniedRouteIdentities > 0},
		{"--require-complete", *complete, !report.Coverage.Complete},
	}
	switch {
	case *machine:
		err = writeJSON(*path, report)
	case *markdown:
		err = output(*path, func(w io.Writer) error {
			_, err := io.WriteString(w, reviewMarkdown(report, gates))
			return err
		})
	default:
		err = output(*path, func(w io.Writer) error { return writeColumns(w, reviewText(report)) })
	}
	if err != nil {
		return err
	}
	for _, gate := range gates {
		if gate.enabled && gate.failed {
			return assertion
		}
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
	impactRows(func(label string, get func(review.Impact) int64) {
		fmt.Fprintf(&w, "  %-31s %16d", label, get(r.Baseline))
		if r.Candidate != nil {
			fmt.Fprintf(&w, " %16d", get(*r.Candidate))
		}
		fmt.Fprintln(&w)
	})
	affectedRoutes(&w, r.Routes, false)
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
	fmt.Fprintf(&w, "  Temporary route allowance requests · %d\n", c.RouteAllowanceRequests)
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

func impactRows(row func(string, func(review.Impact) int64)) {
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
}

func affectedRoutes(w *strings.Builder, routes []review.RouteImpact, markdown bool) {
	if markdown {
		fmt.Fprint(w, "\n### Affected Routes\n\n")
	} else {
		fmt.Fprintln(w, "\nAffected routes")
	}
	const row = "  %-27s %8s %9s %11s %13s\n"
	shown := 0
	for _, route := range routes {
		base, candidate := route.Baseline, route.Candidate
		if base.Denials() == 0 && (candidate == nil || *candidate == base) {
			continue
		}
		if shown == 10 {
			if markdown {
				fmt.Fprintln(w, "\nShowing 10 affected routes. Use `--json` for the full list.")
			} else {
				fmt.Fprintln(w, "  Showing 10 affected routes. Use --json for the full list.")
			}
			return
		}
		if shown == 0 && markdown {
			fmt.Fprintln(w, "| Route | Baseline denials | Candidate denials | Newly denied identities | Extra records |")
			fmt.Fprintln(w, "| --- | ---: | ---: | ---: | ---: |")
		} else if shown == 0 {
			fmt.Fprintln(w, "  Denials by policy, newly denied identities and extra permitted records")
			fmt.Fprintf(w, row, "Route", "Baseline", "Candidate", "New IDs", "Extra records")
		}
		label := route.RouteTemplate
		if route.MappingSource == history.Unmapped {
			label += " " + route.RouteID[:min(12, len(route.RouteID))]
		}
		denials, newly, extra := "-", "-", "-"
		if candidate != nil {
			denials = strconv.Itoa(candidate.Denials())
			newly = strconv.Itoa(route.NewlyDeniedIdentities)
			extra = strconv.FormatInt(route.AdditionalRecords, 10)
		}
		if markdown {
			fmt.Fprintf(w, "| %s | %d | %s | %s | %s |\n", markdownRoute(label), base.Denials(), denials, newly, extra)
		} else {
			if utf8.RuneCountInString(label) > 27 {
				fmt.Fprintf(w, "  %s\n", label)
				label = ""
			}
			fmt.Fprintf(w, row, label, strconv.Itoa(base.Denials()), denials, newly, extra)
		}
		shown++
	}
	if shown == 0 {
		fmt.Fprintln(w, "  No denials or changes.")
	}
}

// Route templates and override prefixes can contain GFM table delimiters,
// inline markup and HTML. Render them as literal text in both contexts.
var markdownRoute = strings.NewReplacer(
	"\\", "\\\\", "|", "\\|", "`", "\\`", "*", "\\*", "_", "\\_", "~", "\\~",
	"[", "\\[", "]", "\\]", "<", "&lt;", ">", "&gt;", "&", "&amp;",
	"\r", " ", "\n", " ",
).Replace

func reviewMarkdown(r review.Report, gates []reviewGate) string {
	var w strings.Builder
	fmt.Fprint(&w, "## Trailglass Policy Review Summary\n\n")
	fmt.Fprintf(&w, "**Observed traffic** · %d requests · %d responses · %d records · %d bytes\n",
		r.Observed.Requests, r.Observed.Responses, r.Observed.Records, r.Observed.Bytes)

	fmt.Fprint(&w, "\n### Enforce Impact\n\n")
	if r.Candidate == nil {
		fmt.Fprintln(&w, "| Metric | Baseline |")
		fmt.Fprintln(&w, "| --- | ---: |")
	} else {
		fmt.Fprintln(&w, "| Metric | Baseline | Candidate |")
		fmt.Fprintln(&w, "| --- | ---: | ---: |")
	}
	impactRows(func(label string, get func(review.Impact) int64) {
		fmt.Fprintf(&w, "| %s | %d |", strings.TrimSpace(label), get(r.Baseline))
		if r.Candidate != nil {
			fmt.Fprintf(&w, " %d |", get(*r.Candidate))
		}
		fmt.Fprintln(&w)
	})
	affectedRoutes(&w, r.Routes, true)

	fmt.Fprint(&w, "\n### Policy Changes\n\n")
	switch {
	case r.Candidate == nil:
		fmt.Fprintln(&w, "Baseline only.")
	case len(r.Changes) == 0:
		fmt.Fprintln(&w, "No D10 changes.")
	default:
		for _, change := range r.Changes {
			fmt.Fprintf(&w, "- `%s` changed from `%s` to `%s`", change.Field, change.Before, change.After)
			if change.Prefix != "" {
				fmt.Fprintf(&w, " on %s", markdownRoute(change.Prefix))
			}
			fmt.Fprintln(&w)
		}
	}
	fmt.Fprint(&w, "\n### Exposure Trade-off\n\n")
	if r.Candidate == nil {
		fmt.Fprintln(&w, "Supply `--candidate-dir` to compare exposure.")
	} else {
		fmt.Fprintf(&w, "- Newly blocked identities · %d\n- Newly blocked route/identity pairs · %d\n", r.NewlyDeniedIdentities, r.NewlyDeniedRouteIdentities)
		fmt.Fprintf(&w, "- Additional records permitted · %d\n- Additional bytes permitted · %d\n", r.AdditionalRecords, r.AdditionalBytes)
	}

	fmt.Fprint(&w, "\n### Coverage & Gate Verification\n\n")
	c := r.Coverage
	fmt.Fprintf(&w, "- Temporary route allowance requests · %d\n\n", c.RouteAllowanceRequests)
	if c.Complete {
		fmt.Fprintln(&w, "**Complete coverage.**")
	} else {
		fmt.Fprintln(&w, "**Incomplete coverage.**")
	}
	fmt.Fprintf(&w, "%d dropped events · %d unmapped requests · %d missing responses\n", c.Dropped, c.Unmapped, c.Missing)
	for _, reason := range c.Reasons {
		fmt.Fprintln(&w, "-", strings.ReplaceAll(reason, "_", " "))
	}
	if slices.Contains(c.Reasons, "unresolved_route_override") {
		fmt.Fprintln(&w, "\nSet `--route-templates` on init or shield, or supply `--routes` to review.")
	}
	fmt.Fprintln(&w)
	checked := false
	for _, gate := range gates {
		if !gate.enabled {
			continue
		}
		checked = true
		status := "Passed"
		if gate.failed {
			status = "Failed"
		}
		fmt.Fprintf(&w, "- `%s` · **%s**\n", gate.flag, status)
	}
	if !checked {
		fmt.Fprintln(&w, "No gates requested.")
	}
	fmt.Fprintln(&w, "\n_Dry run only. No policy or live state changed._")
	return w.String()
}
