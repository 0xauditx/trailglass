package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/0xauditx/trailglass/internal/config"
	"github.com/0xauditx/trailglass/internal/engine"
	"github.com/0xauditx/trailglass/internal/event"
	"github.com/0xauditx/trailglass/internal/ingest"
	"github.com/0xauditx/trailglass/internal/policy"
	"github.com/0xauditx/trailglass/internal/replay"
)

func parser(format, tenant, keyPath string, trusted bool) (ingest.Parser, error) {
	if format == "canonical" {
		return event.ParseEvent, nil
	}
	decode := map[string]func(ingest.Gateway, []byte) (event.Event, error){
		"nginx":           ingest.Gateway.ParseNginxLog,
		"envoy":           ingest.Gateway.ParseEnvoyLog,
		"nginx_combined":  ingest.Gateway.ParseNginxCombined,
		"aws_alb":         ingest.Gateway.ParseAWSALB,
		"cloudflare_json": ingest.Gateway.ParseCloudflareJSON,
	}[format]
	if !event.ValidRef(tenant) || decode == nil {
		return nil, invalid
	}
	g := ingest.Gateway{Tenant: tenant, Trusted: trusted}
	if keyPath == "" {
		g.Key = make([]byte, 32)
		if _, err := rand.Read(g.Key); err != nil {
			return nil, err
		}
	} else {
		if keyPath == "-" {
			return nil, invalid
		}
		key, err := readSmall(keyPath, 4096)
		if err != nil {
			return nil, err
		}
		if len(key) < 32 {
			return nil, invalid
		}
		g.Key = key
	}
	return func(b []byte) (event.Event, error) { return decode(g, b) }, nil
}

func analyze(mode string, args []string) error {
	f := flags(mode)
	in := f.String("input", "", "input file or -")
	format := f.String("format", "canonical", "canonical | nginx | envoy | nginx_combined | aws_alb | cloudflare_json")
	path := f.String("config", "", "engine configuration")
	dest := f.String("output", "", "new findings JSONL file (default stdout)")
	tenant := f.String("tenant", "local", "gateway tenant")
	key := f.String("network-key-file", "", "gateway HMAC key, at least 32 bytes (default ephemeral)")
	trust := f.Bool("trusted-gateway", false, "map gateway marker and tripwire fields as observed")
	strict := f.Bool("strict", false, "stop at first malformed line")
	var follow bool
	var report, export, out string
	if mode == "ingest" {
		f.BoolVar(&follow, "follow", false, "follow a regular file")
	} else {
		f.StringVar(&report, "report", "", "new simulation JSON file")
		f.StringVar(&export, "export-format", policy.Canonical, "canonical | nginx | envoy_rbac | cloudflare_waf | webhook")
		f.StringVar(&out, "export-out", "", "new review file")
	}
	if err := parse(f, args); err != nil {
		return err
	}
	if *in == "" || follow && *in == "-" {
		return invalid
	}
	if mode == "replay" {
		switch export {
		case policy.Canonical, policy.Nginx, policy.Envoy, policy.Cloudflare, policy.Webhook:
		default:
			return invalid
		}
		if report != "" && (report == *dest || report == out) || out != "" && out == *dest {
			return invalid
		}
	}
	c, err := loadConfig(*path)
	if err != nil {
		return err
	}
	decode, err := parser(*format, *tenant, *key, *trust)
	if err != nil {
		return err
	}
	reader := ingest.Reader{Parse: decode, MaxBytes: c.EventMaxBytes, Strict: *strict, OnError: func(e ingest.LineError) { fmt.Fprintln(os.Stderr, e) }}
	src := os.Stdin
	if !follow && *in != "-" {
		src, err = os.Open(*in)
		if err != nil {
			return err
		}
		defer src.Close()
	}
	return output(*dest, func(w io.Writer) error {
		enc := json.NewEncoder(w)
		var writeErr error
		sink := engine.Sink{OnFinding: func(f engine.Finding) {
			if writeErr == nil {
				writeErr = enc.Encode(f)
			}
		}}
		var events []event.Event
		emit := func(v event.Event) error { events = append(events, v); return nil }
		if mode == "ingest" {
			e, err := engine.NewWithSink(c, sink)
			if err != nil {
				return err
			}
			emit = func(v event.Event) error {
				if err := e.Process(v); err != nil {
					return err
				}
				return writeErr
			}
		}
		var stats ingest.Stats
		var readErr error
		if follow {
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			stats, readErr = reader.Follow(ctx, *in, emit)
			if errors.Is(readErr, context.Canceled) {
				readErr = nil
			}
		} else {
			stats, readErr = reader.Read(src, emit)
		}
		fmt.Fprintf(os.Stderr, "lines=%d accepted=%d malformed=%d\n", stats.Lines, stats.Accepted, stats.Malformed)
		if errors.As(readErr, new(ingest.LineError)) || readErr == nil && stats.Malformed > 0 && stats.Accepted == 0 {
			return invalid
		}
		if readErr != nil {
			return readErr
		}
		if mode == "ingest" {
			return nil
		}
		return offline(c, events, sink, &writeErr, report, export, out)
	})
}

func offline(c config.Config, events []event.Event, sink engine.Sink, writeErr *error, report, format, out string) error {
	var plans []engine.ContainmentPlan
	if out != "" {
		sink.OnPlan = func(p engine.ContainmentPlan) { plans = append(plans, p) }
	}
	result, err := replay.RunWithSink(c, events, time.Time{}, nil, sink)
	if err != nil {
		return err
	}
	if *writeErr != nil {
		return *writeErr
	}
	if result.Counters.EventsProcessed+result.Counters.DuplicatesDropped != uint64(len(events)) || len(result.Reports) != 3 {
		return assertion
	}
	for _, r := range result.Reports {
		if r.Validate() != nil {
			return assertion
		}
	}
	if report != "" {
		if err = writeJSON(report, result.Reports); err != nil {
			return err
		}
	}
	if out == "" {
		return nil
	}
	return output(out, func(w io.Writer) error {
		for _, p := range plans {
			data, err := policy.Export(format, p)
			if err != nil {
				return assertion
			}
			if format != policy.Nginx {
				data = append(data, '\n')
			}
			if _, err = w.Write(data); err != nil {
				return err
			}
		}
		return nil
	})
}
