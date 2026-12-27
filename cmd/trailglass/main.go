// Command trailglass runs evidence analysis and opt-in real-time defenses.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"syscall"

	"github.com/0xauditx/trailglass/internal/bench"
	"github.com/0xauditx/trailglass/internal/config"
	"github.com/0xauditx/trailglass/internal/console"
	"github.com/0xauditx/trailglass/internal/livedemo"
	"github.com/0xauditx/trailglass/internal/observability"
	"github.com/0xauditx/trailglass/internal/policy"
)

var version = "dev"
var commit = "unknown"
var buildTime = "unknown"
var invalid = errors.New("invalid arguments or input")
var assertion = errors.New("verification failed")

func main() {
	err := run(os.Args[1:])
	if err == nil || errors.Is(err, flag.ErrHelp) {
		return
	}
	code := 1
	switch {
	case errors.Is(err, invalid):
		code = 2
	case errors.Is(err, assertion):
		code = 3
	}
	// Never print flag values, input bytes, secrets or local file paths.
	var pe *os.PathError
	if errors.As(err, &pe) {
		err = fmt.Errorf("local file %s failed: %w", pe.Op, pe.Err)
	}
	fmt.Fprintln(os.Stderr, "trailglass:", err)
	os.Exit(code)
}

const usage = `trailglass — Response-aware HTTP API & MCP exfiltration budget controller

Usage: trailglass <command> [flags]

Inline Protection & Operations
  shield              Proxy HTTP traffic and inspect upstream responses
  authorize           Serve gateway authorization and response observations
  init                Create a runtime configuration, keys and rule packs
  doctor              Check the configuration and probe the upstream
  rules list|test     List rules or test a request and response offline
  learn               Calibrate route budgets from a live or saved profile
  remediate           Process decisions through remediation adapters

Verification & Diagnostics
  policy review       Preview export budget enforcement from local history
  demo                Run a replay demo or try live protection with --live
  eval                Evaluate detection scenarios and verify expectations
  bench               Benchmark the engine with synthetic traffic
  version             Print version and build information as JSON

Offline Log Replay
  ingest              Analyze events in input order
  replay              Replay events in time order and simulate containment
  serve               Start the loopback replay console
  marker mint|verify  Issue or verify a signed marker

Quick start
  trailglass shield --upstream http://127.0.0.1:9000 \
    --mode shadow --credential-headers default \
    --console-listen 127.0.0.1:8787

  trailglass demo --live

  trailglass init --preset api --route-templates /api/customers,/api/orders \
    --budget-history-dir ./trial/history --out ./trial \
    --upstream http://127.0.0.1:9000
  # The API preset includes --credential-headers default.
  trailglass doctor --runtime-config ./trial/runtime.json
  trailglass shield --runtime-config ./trial/runtime.json
  # Stop Shield after collecting shadow traffic, then review it.
  trailglass policy review --history ./trial/history

Run "trailglass <command> --help" for command flags.
`

// Wrap long configured values without discarding rule details.
func writeColumns(w io.Writer, text string) error {
	var out strings.Builder
	for line := range strings.Lines(text) {
		r := []rune(strings.TrimSuffix(line, "\n"))
		for width := 80; len(r) > width; width = 74 {
			end := width
			for end > 6 && r[end] != ' ' {
				end--
			}
			if end <= 6 {
				end = width
			}
			out.WriteString(string(r[:end]))
			out.WriteString("\n      ")
			r = r[end:]
			for len(r) > 0 && r[0] == ' ' {
				r = r[1:]
			}
		}
		out.WriteString(string(r))
		out.WriteByte('\n')
	}
	_, err := io.WriteString(w, out.String())
	return err
}

func run(args []string) error {
	if len(args) > 0 {
		switch args[0] {
		case "init":
			return initCommand(args[1:])
		case "doctor":
			return doctorCommand(args[1:])
		case "rules":
			return rulesCommand(args[1:], os.Stdout)
		case "learn":
			return learnCommand(args[1:])
		case "policy":
			return policyCommand(args[1:])
		case "version":
			if len(args) != 1 {
				return invalid
			}
			return json.NewEncoder(os.Stdout).Encode(map[string]string{"version": version, "commit": commit, "build_time": buildTime, "go_version": runtime.Version()})
		case "demo":
			return demo(args[1:])
		case "bench":
			return benchmark(args[1:])
		case "eval":
			return evalCommand(args[1:])
		case "remediate":
			return remediateCommand(args[1:])
		case "shield", "authorize":
			return realtime(args[0], args[1:])
		case "serve":
			return serve(args[1:])
		case "ingest", "replay":
			return analyze(args[0], args[1:])
		case "marker":
			if len(args) > 1 && (args[1] == "mint" || args[1] == "verify") {
				return markers(args[1], args[2:])
			}
		}
	}
	if len(args) == 1 && (args[0] == "--help" || args[0] == "-h") {
		fmt.Fprint(os.Stdout, usage)
		return flag.ErrHelp
	}
	fmt.Fprint(os.Stderr, usage)
	return invalid
}

func flags(name string) *flag.FlagSet {
	f := flag.NewFlagSet(name, flag.ContinueOnError)
	f.SetOutput(io.Discard)
	// Parse calls Usage on errors too. Only show defaults for explicit help.
	f.Usage = func() {}
	return f
}

type usageError string

func (e usageError) Error() string { return string(e) }
func (e usageError) Unwrap() error { return invalid }

func parse(f *flag.FlagSet, args []string) error {
	cmd := f.Name()
	hint := "run 'trailglass " + cmd + " --help'"
	if err := f.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			f.SetOutput(os.Stderr)
			fmt.Fprintln(os.Stderr, "trailglass", cmd)
			f.PrintDefaults()
			f.SetOutput(io.Discard)
			return err
		}
		// Never forward flag's diagnostic: it can contain both the supplied
		// value and a custom parser's error. Only display registered names.
		msg := err.Error()
		if name, ok := strings.CutPrefix(msg, "flag provided but not defined: -"); ok && cmd == "authorize" && shieldOnlyFlag(name) {
			return usageError("--" + name + " is only available with shield; " + hint)
		}
		name, missing := strings.CutPrefix(msg, "flag needs an argument: -")
		if !missing && strings.HasPrefix(msg, "invalid ") {
			// Separate the quoted value from the flag name for both bool
			// ("for -x") and other ("for flag -x") diagnostics.
			const separator = `" for `
			if i := strings.LastIndex(msg, separator); i >= 0 {
				suffix := strings.TrimPrefix(msg[i+len(separator):], "flag ")
				name, _, _ = strings.Cut(strings.TrimPrefix(suffix, "-"), ":")
			}
		}
		if known := f.Lookup(name); known != nil {
			return usageError("invalid value for --" + known.Name + "; " + hint)
		}
		return usageError(fmt.Sprintf("unknown flag for %q; %s for available flags", cmd, hint))
	}
	if f.NArg() != 0 {
		return usageError(fmt.Sprintf("unexpected positional argument for %q; %s", cmd, hint))
	}
	return nil
}

func loadConfig(path string) (config.Config, error) {
	if path == "" {
		return config.Default(), nil
	}
	f, err := os.Open(path)
	if err != nil {
		return config.Config{}, err
	}
	defer f.Close()
	c, err := config.Load(f)
	if errors.Is(err, config.ErrInvalid) {
		return c, fmt.Errorf("%w: configuration", invalid)
	}
	return c, err
}

func readSmall(path string, limit int64) ([]byte, error) {
	f := os.Stdin
	if path != "-" {
		var err error
		f, err = os.Open(path)
		if err != nil {
			return nil, err
		}
		defer f.Close()
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, invalid
	}
	return b, nil
}

func output(path string, fn func(io.Writer) error) (err error) {
	if path == "" || path == "-" {
		return fn(os.Stdout)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	return fn(f)
}

func writeJSON(path string, v any) error {
	return output(path, func(w io.Writer) error {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(v)
	})
}

func demo(args []string) error {
	f := flags("demo")
	realtime := f.Bool("live", false, "run the loopback HTTP defense scenarios")
	once := f.Bool("once", false, "run --live once and exit")
	seed := f.Uint64("seed", bench.DefaultSeed, "synthetic seed")
	addr := f.String("listen", console.DefaultAddr, "loopback console address")
	skip := f.Bool("no-serve", false, "print the report and exit")
	if err := parse(f, args); err != nil {
		return err
	}
	if *once && !*realtime {
		return invalid
	}
	if *realtime {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		if *skip || *once {
			return livedemo.Run(ctx)
		}
		return livedemo.Serve(ctx, *addr)
	}
	d, err := bench.EnterpriseDemo(*seed)
	if err != nil {
		return err
	}
	if len(d.Plans) != 2 || d.Plans[1].TargetRef != "Session_B" || d.Counters.MarkerCorrelationRevocations != 1 || d.Reports[2].KnownBenignAffected != 0 {
		return assertion
	}
	fmt.Printf("TRAILGLASS · enterprise-demo · seed %d · %d sessions · PASSIVE / DRY RUN\n", *seed, d.Reports[0].ObservedSessions)
	fmt.Println("01  Session A → B across exits · verified flow + independent policy violation · B only")
	fmt.Println("02  Session C → D / E / F · marker_fanout_warning · contaminated link revoked")
	fmt.Printf("%-22s %9s %9s %11s %9s %13s\n", "Strategy", "Affected", "Benign", "Violations", "Unknown", "Requests after")
	for _, r := range d.Reports {
		fmt.Printf("%-22s %9d %9d %11d %9d %13d\n", r.Strategy, r.AffectedSessions, r.KnownBenignAffected, r.KnownViolationAffected, r.UnknownAffected, r.SimulatedRequestsAfterDecision)
	}
	if *skip {
		return nil
	}
	metrics := new(observability.Metrics)
	metrics.Update(d.Counters)
	for _, finding := range d.Findings {
		metrics.Finding(finding)
	}
	ui, err := console.New(*addr, metrics)
	if err != nil {
		return fmt.Errorf("%w: %v", invalid, err)
	}
	snap := console.Build("DEMO / REPLAY", d.Result, d.Events)
	snap.CI = d.CI
	snap.Agents = d.Agents
	ui.Publish(snap)
	return listen(ui, nil, nil)
}

func rate(v *float64) string {
	if v == nil {
		return "n/a"
	}
	return strconv.FormatFloat(*v, 'g', 6, 64)
}

func benchmark(args []string) error {
	f := flags("bench")
	profile := f.String("profile", "core", "core | end_to_end | saturation")
	seed := f.Uint64("seed", bench.DefaultSeed, "synthetic seed")
	n := f.Int("sessions", 300000, "total sessions")
	path := f.String("output", "", "new JSON file (default stdout)")
	if err := parse(f, args); err != nil {
		return err
	}
	if *n <= 0 || (*profile != "core" && *profile != "end_to_end" && *profile != "saturation") {
		return invalid
	}
	r, err := bench.Run(*profile, *n, *seed)
	if err != nil {
		return err
	}
	if err = writeJSON(*path, r); err != nil {
		return err
	}
	w := os.Stderr
	fmt.Fprintf(w, "%s · seed %d · %d sessions / %d events · %.2f ms · %.0f events/s\n", r.Profile, r.Seed, r.Sessions, r.Events, r.Elapsed, r.Throughput)
	fmt.Fprintf(w, "p50/p95/p99 ≤ %d/%d/%d µs · peak RSS %.2f MiB · heap in use %.2f MiB\n", r.Latency.P50, r.Latency.P95, r.Latency.P99, r.PeakRSS, r.HeapInuse)
	fmt.Fprintf(w, "Policy recall/precision %s/%s · session FPR %s · link precision/recall %s/%s\n", rate(r.PolicyRecall), rate(r.PolicyPrecision), rate(r.SessionFPR), rate(r.LinkPrecision), rate(r.LinkRecall))
	fmt.Fprintf(w, "Contamination recall %s · retained at decision %s · false revocation rate %s · incorrect provisional/active %d/%d\n", rate(r.ContaminationRecall), rate(r.ContaminationRetained), rate(r.FalseRevocationRate), r.IncorrectProvisional, r.IncorrectActive)
	for _, k := range []string{policy.Network, policy.Session, policy.Qualified} {
		a := r.Collateral[k]
		fmt.Fprintf(w, "%-20s benign median/p95/worst %g/%d/%d\n", k, a.Median, a.P95, a.Worst)
	}
	fmt.Fprintln(w, r.Disclosure)
	return nil
}
