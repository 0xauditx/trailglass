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

func evalCommand(args []string) error {
	f := flags("eval")
	path := f.String("output", "", "write a new private JSON report file")
	asJSON := f.Bool("json", false, "print JSON instead of the summary table")
	if err := parse(f, args); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	report, err := eval.Run(ctx)
	if err != nil {
		return err
	}
	if *path != "" && *path != "-" {
		if err := writeJSON(*path, report); err != nil {
			return err
		}
	}
	if *asJSON || *path == "-" {
		err = writeJSON("", report)
	} else {
		_, err = fmt.Fprint(os.Stdout, evalTable(report))
	}
	if err != nil {
		return err
	}
	if !report.Passed {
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
		}
		out.WriteByte('\n')
		for _, failure := range s.Failures {
			fmt.Fprintf(&out, "      %s\n", failure)
		}
	}
	fmt.Fprintf(&out, "%d/%d passed · Sent includes verification traffic · Origin counts upstream hits\n%s\n", passed, len(report.Scenarios), report.Disclosure)
	return out.String()
}
