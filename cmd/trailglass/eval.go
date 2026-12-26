package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/0xauditx/trailglass/internal/eval"
)

// Normalize the one-shot live demo alias at the CLI boundary. The demo
// command owns its private FlagSet and already implements --no-serve.
func init() {
	if len(os.Args) < 4 || os.Args[1] != "demo" {
		return
	}
	live, once := false, -1
	for i := 2; i < len(os.Args); i++ {
		switch os.Args[i] {
		case "--":
			return
		case "--listen", "-listen", "--seed", "-seed":
			i++ // A flag value is never an alias.
		case "--live", "-live", "--live=true", "-live=true":
			live = true
		case "--once", "-once":
			once = i
		}
	}
	if live && once >= 0 {
		os.Args[once] = "--no-serve"
	}
}

func evalCommand(args []string) error {
	f := flags("eval")
	path := f.String("output", "", "write a new private JSON report file")
	compare := f.Bool("compare", false, "compare shadow, challenge-only and enforce over local TLS")
	asJSON := f.Bool("json", false, "print JSON instead of the summary table")
	if err := parse(f, args); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var report any
	var table string
	var passed bool
	if *compare {
		r, err := eval.RunCompare(ctx)
		if err != nil {
			return err
		}
		report, passed, table = r, r.Passed, compareTable(r)
	} else {
		r, err := eval.Run(ctx)
		if err != nil {
			return err
		}
		report, passed, table = r, r.Passed, evalTable(r)
	}
	if *path != "" && *path != "-" {
		if err := writeJSON(*path, report); err != nil {
			return err
		}
	}
	var err error
	if *asJSON || *path == "-" {
		err = writeJSON("", report)
	} else {
		_, err = fmt.Fprint(os.Stdout, table)
	}
	if err != nil {
		return err
	}
	if !passed {
		return assertion
	}
	return nil
}

func evalTable(report eval.Report) string {
	var out strings.Builder
	out.WriteString("TRAILGLASS · Local loopback evaluation · TLS · enforce\n")
	fmt.Fprintf(&out, "%-4s  %-25s %4s %6s %3s %3s  %s\n", "Test", "Scenario", "Sent", "Origin", "429", "403", "Measurements")
	passed := 0
	for _, s := range report.Scenarios {
		status := "FAIL"
		if s.Passed {
			status = "PASS"
			passed++
		}
		fmt.Fprintf(&out, "%-4s  %s %-22s %4d %6d %3d %3d  ", status, s.ID, s.Name, s.RequestsSent, s.OriginHits, s.Challenged, s.Blocked)
		switch s.ID {
		case "S1":
			fmt.Fprintf(&out, "first block #%d in %.3f ms, dynamic IP remediated=%t", s.BlockedAtRequest, s.TimeToBlockMS, s.DynamicIPRemediated)
		case "S2":
			fmt.Fprintf(&out, "proxy suspected=%t, JA4_c fixture mismatch=%t", s.ProxyMITMSuspected, s.JA4CContradiction)
		case "S3":
			fmt.Fprintf(&out, "%d/%d records delivered, %d prevented, response webhook=%t", s.RecordsDelivered, s.RecordsAttempted, s.RecordsPrevented, s.ResponseWebhook)
		case "S4":
			fmt.Fprintf(&out, "introspection=%d, batch origin hits=%d, body preserved=%t", s.IntrospectionStatus, *s.BatchOriginHits, s.BodyPreserved)
		case "S5":
			fmt.Fprintf(&out, "write=%d, replay=%d, cross-worker evidence=%t", s.WriteStatus, s.ReplayStatus, s.CrossWorkerEdge)
		case "S6":
			fmt.Fprintf(&out, "benign disrupted=%d/%d (%.2f%% false positives)", s.BenignDisrupted, s.RequestsSent, 100*s.FalsePositiveRate)
			fmt.Fprintf(&out, "\nS6 p50/p99 · through Shield %.3f/%.3f ms · overhead vs direct TLS %.3f/%.3f ms", s.P50MS, s.P99MS, s.OverheadP50MS, s.OverheadP99MS)
		case "S7":
			fmt.Fprintf(&out, "MCP batch=%d, benign disrupted=%d/2, single-request D11 webhook=%t, drops=%d", s.MCPStatus, s.BenignDisrupted, s.MCPWebhook, s.RemediationDrops)
		}
		out.WriteByte('\n')
		for _, failure := range s.Failures {
			fmt.Fprintf(&out, "      %s\n", failure)
		}
	}
	fmt.Fprintf(&out, "%d/%d passed · Sent includes verification traffic · Origin counts upstream hits\n%s\n", passed, len(report.Scenarios), report.Disclosure)
	return out.String()
}

func compareTable(report eval.CompareReport) string {
	var out strings.Builder
	out.WriteString("TRAILGLASS · Local TLS comparison · Shadow observes only · Challenge-Only uses PoW\n")
	const format = "%-27s %20s %20s %20s\n"
	row := func(label string, values [3]string) {
		fmt.Fprintf(&out, format, label, values[0], values[1], values[2])
	}
	row("Scenario / metric", [3]string{"Shadow", "Challenge-Only", "Trailglass Enforce"})
	out.WriteString(strings.Repeat("─", 90) + "\n")
	const fields = "Sent Hits  429  403"
	row("", [3]string{fields, fields, fields})
	passed := 0
	for i, s := range report.Enforce.Scenarios {
		if s.Passed {
			passed++
		}
		var counts, records, detail [3]string
		for j, item := range []eval.Scenario{report.Shadow.Scenarios[i], report.Challenge.Scenarios[i], s} {
			counts[j] = fmt.Sprintf("%4d %4d %4d %4d", item.RequestsSent, item.TotalOriginHits, item.Challenged, item.Blocked)
			records[j] = fmt.Sprintf("%d / %d", item.OriginRecords, item.RecordsPrevented)
			switch s.ID {
			case "S3":
				detail[j] = fmt.Sprintf("%t", item.ResponseWebhook)
			case "S5":
				detail[j] = fmt.Sprintf("%d (%d) / %d (%d)", item.WriteStatus, item.OriginHits, item.ReplayStatus, item.ReplayOriginHits)
			case "S6":
				detail[j] = fmt.Sprintf("%d / %d", item.BenignDisrupted, item.RequestsSent)
			case "S7":
				detail[j] = fmt.Sprintf("%d / webhook=%t", item.MCPStatus, item.MCPWebhook)
			}
		}
		row(s.ID+"  "+s.Name, counts)
		switch s.ID {
		case "S3", "S4":
			if s.ID == "S4" {
				row("    Delivered / prevented", records)
			} else {
				row("    Leaked / prevented", records)
				row("    Session webhook", detail)
			}
		case "S5":
			row("    Write / replay (hits)", detail)
		case "S6":
			row("    Benign disrupted", detail)
			for j, b := range []*eval.Benign{report.Shadow.Scenarios[i].Benign, report.Challenge.Scenarios[i].Benign, s.Benign} {
				detail[j] = fmt.Sprintf("%.3f / %+.3f", b.P50MS, b.OverheadP50MS)
			}
			row("    P50 / overhead (ms)", detail)
		case "S7":
			row("    Sensitive batch / D11", detail)
		}
		for _, failure := range s.Failures {
			fmt.Fprintf(&out, "    FAIL %s · %s\n", s.ID, failure)
		}
	}
	fmt.Fprintf(&out, "%d/%d enforce passed · Hits include replay · Sent includes PoW verification\n%s\n", passed, len(report.Enforce.Scenarios), report.Enforce.Disclosure)
	return out.String()
}
