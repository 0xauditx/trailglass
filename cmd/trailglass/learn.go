package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing/fstest"
	"text/tabwriter"
	"time"

	"github.com/0xauditx/trailglass/internal/live"
	"github.com/0xauditx/trailglass/internal/rules"
	embedded "github.com/0xauditx/trailglass/rules"
)

// Neither local console reads nor preflight probes may follow redirects
// or use a proxy from the environment.
func directClient() *http.Client {
	return &http.Client{
		Transport:     &http.Transport{DisableCompression: true, MaxResponseHeaderBytes: 64 << 10},
		Timeout:       3 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

const maxProfileBytes = 8 << 20

func consoleProfile(raw string) ([]byte, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, invalid
	}
	addr, err := netip.ParseAddrPort(u.Host)
	if err != nil || !addr.Addr().IsLoopback() || addr.Port() == 0 {
		return nil, invalid
	}
	client := directClient()
	defer client.CloseIdleConnections()
	resp, err := client.Get("http://" + addr.String() + "/api/live/profile")
	if err != nil {
		return nil, errors.New("cannot reach loopback console")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New("console profile request failed")
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxProfileBytes+1))
	if err != nil || len(data) > maxProfileBytes {
		return nil, invalid
	}
	return data, nil
}

var packNames = [...]string{"behaviors.json", "decoys.json", "fingerprints.json"}

// Keep the original JSON for metadata and durations. rules.Window only
// unmarshals strings and would otherwise marshal as a nanosecond count.
func effectivePacks(dir string) (fstest.MapFS, error) {
	var root *os.Root
	if dir != "" {
		var err error
		root, err = os.OpenRoot(dir)
		if err != nil {
			return nil, err
		}
		defer root.Close()
	}
	packs := fstest.MapFS{}
	for _, name := range packNames {
		data, err := embedded.Builtin.ReadFile(name)
		if err != nil {
			return nil, err
		}
		if root != nil {
			f, err := root.Open(name)
			if err == nil {
				data, err = io.ReadAll(io.LimitReader(f, 1<<20+1))
				if err = errors.Join(err, f.Close()); err != nil || len(data) > 1<<20 {
					return nil, invalid
				}
			} else if !errors.Is(err, os.ErrNotExist) {
				return nil, err
			}
		}
		packs[name] = &fstest.MapFile{Data: data}
	}
	return packs, nil
}

func calibrated(r live.RouteProfile, headroom float64) rules.Limits {
	const defaultMin = 10
	challenge := 1 + (headroom-1)/2
	records := max(defaultMin, int(math.Ceil(float64(max(r.P95Records, r.P99Records))*challenge)))
	pages := max(5, int(math.Ceil(float64(r.P95Pages)*challenge)))
	return rules.Limits{
		ChallengeRecords: records, BlockRecords: max(records+1, int(math.Ceil(float64(r.MaxRecords)*headroom))),
		ChallengePages: pages, BlockPages: max(pages+1, int(math.Ceil(float64(r.MaxPages)*headroom))),
	}
}

// Divide first so even two full uint64 counters cannot overflow the sum.
func highSkipping(r live.RouteProfile) bool {
	c, t := r.CompleteResponses, r.TruncatedResponses
	if c == 0 && t == 0 && r.Samples > 0 {
		return false // legacy profile without inspection quality
	}
	return r.SkippedResponses > c/4+t/4+(c%4+t%4)/4
}

func learnCommand(args []string) error {
	f := flags("learn")
	console := f.String("from-console", "", "loopback HTTP console base URL")
	file := f.String("from-file", "", "saved profile JSON")
	dir := f.String("rules-dir", "", "base rule pack directory")
	headroom := f.Float64("headroom", 2, "budget multiplier (1.2..10)")
	allowTruncated := f.Bool("allow-truncated", false, "allow calibration when more than 20% of inspected responses are truncated")
	allowSkipped := f.Bool("allow-skipped", false, "allow calibration when more than 20% of responses are skipped")
	minSamples := f.Int("min-samples", 3, "minimum session windows per route")
	dest := f.String("output", "", "behaviors.json file to publish atomically (default stdout)")
	if err := parse(f, args); err != nil {
		return err
	}
	if (*console == "") == (*file == "") || !(*headroom >= 1.2 && *headroom <= 10) || *minSamples < 1 {
		return invalid
	}
	var data []byte
	var err error
	if *file != "" {
		data, err = readSmall(*file, maxProfileBytes)
	} else {
		data, err = consoleProfile(*console)
	}
	if err != nil {
		return err
	}
	var profile live.ProfileSnapshot
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if dec.Decode(&profile) != nil || profile.Routes == nil || dec.Decode(new(any)) != io.EOF {
		return invalid
	}

	base, err := rules.Load(*dir)
	if err != nil {
		return errors.New("invalid base rules")
	}
	packs, err := effectivePacks(*dir)
	if err != nil {
		return err
	}
	budgetRules := base.Behaviors().ExfilBudget
	overrides := slices.Clone(budgetRules.RouteOverrides)
	if overrides == nil {
		overrides = []rules.RouteOverride{}
	}
	index := make(map[string]int)
	for i, o := range overrides {
		index[o.PathPrefix] = i
	}

	var summary bytes.Buffer
	table := tabwriter.NewWriter(&summary, 0, 0, 2, ' ', 0)
	fmt.Fprintln(table, "ROUTE\tSAMPLES\tCOMPLETE\tTRUNCATED\tSKIPPED\tP95/MAX BYTES\tP99/MAX\tRECORDS CHALLENGE/BLOCK\tPAGES CHALLENGE/BLOCK\tSTATUS")
	type plan struct {
		skip   bool
		status string
	}
	plans := make(map[string]plan, len(profile.Routes))
	calibratedCount, highTruncationCount, highSkippingCount := 0, 0, 0
	for _, r := range profile.Routes {
		if _, seen := plans[r.RouteTemplate]; seen || r.Samples < 0 || r.P95Bytes < 0 || r.P95Bytes > r.MaxBytes || r.MaxRecords < 0 || r.P95Records < 0 || r.P99Records < 0 || r.P95Pages < 0 ||
			r.P95Pages > r.MaxPages || max(r.P95Records, r.P99Records) > r.MaxRecords || r.MaxRecords > 1_000_000_000 || r.MaxPages > 1_000_000 {
			return invalid
		}
		var notes []string
		skip := false
		if r.Samples < *minSamples {
			skip = true
			notes = append(notes, fmt.Sprintf("%d/%d samples", r.Samples, *minSamples))
		}
		if r.MaxRecords == 0 {
			skip = true
			notes = append(notes, "no records")
		}
		quality := func(reason, flag string, allowed bool) {
			note := "WARNING >20% " + reason
			if allowed {
				note += ", allowed"
			} else {
				note += " (use " + flag + " to override)"
				skip = true
			}
			notes = append(notes, note)
		}
		if r.TruncatedResponses > r.CompleteResponses/4 {
			highTruncationCount++
			quality("truncated", "--allow-truncated", *allowTruncated)
		}
		if highSkipping(r) {
			highSkippingCount++
			quality("skipped", "--allow-skipped", *allowSkipped)
		}
		if r.CompleteResponses == 0 && r.TruncatedResponses == 0 && r.Samples > 0 {
			notes = append(notes, "inspection quality unknown")
		}
		plans[r.RouteTemplate] = plan{skip, strings.Join(notes, ", ")}
	}
	// Preserve both limits and metering for skipped routes. A new override
	// on the child itself could enable metering, so withhold conflicting
	// parents down to the longest prefix already protecting the child.
	for _, child := range profile.Routes {
		path := child.RouteTemplate
		if !plans[path].skip {
			continue
		}
		prefix, _ := live.EffectiveLimitsForRoute(path, budgetRules)
		for n := min(len(path)-1, 1024); n >= max(1, len(prefix)); n-- {
			parent := path[:n]
			if p, ok := plans[parent]; ok && !p.skip {
				p.skip = true
				p.status = strings.TrimSpace(p.status + fmt.Sprintf(" WARNING prefix unchanged to preserve skipped child %.1024q", path))
				plans[parent] = p
			}
		}
	}
	for _, r := range profile.Routes {
		fmt.Fprintf(table, "%q\t%d\t%d\t%d\t%d\t%d/%d\t%d/%d\t", r.RouteTemplate, r.Samples, r.CompleteResponses, r.TruncatedResponses, r.SkippedResponses, r.P95Bytes, r.MaxBytes, r.P99Records, r.MaxRecords)
		p := plans[r.RouteTemplate]
		if p.skip {
			fmt.Fprintln(table, "-\t-\tskipped, "+p.status)
			continue
		}
		l := calibrated(r, *headroom)
		calibratedCount++
		// Learning only calibrates records and pages. Preserve byte policy even
		// when a new route would shadow a broader override.
		prev := live.EffectiveLimits(r.RouteTemplate, budgetRules)
		l.ChallengeBytes, l.BlockBytes = prev.ChallengeBytes, prev.BlockBytes
		o := rules.RouteOverride{PathPrefix: r.RouteTemplate, Limits: l}
		if i, ok := index[r.RouteTemplate]; ok {
			overrides[i] = o
		} else {
			overrides = append(overrides, o)
		}
		fmt.Fprintf(table, "%d/%d\t%d/%d\t%s\n", l.ChallengeRecords, l.BlockRecords, l.ChallengePages, l.BlockPages, strings.TrimSpace("calibrated "+p.status))
	}
	if err := table.Flush(); err != nil {
		return err
	}
	source := "embedded defaults"
	if *dir != "" {
		source = fmt.Sprintf("--rules-dir %q", *dir)
	}
	footer := fmt.Sprintf(`
Routes       %d calibrated, %d skipped
Quality: %d high-truncation, %d high-skipping
Bytes        preserved (wire-volume policy unchanged)
Block scope  %s (unchanged)
API warning  %s (unchanged)
Base rules   %s
`, calibratedCount, len(profile.Routes)-calibratedCount, highTruncationCount, highSkippingCount, budgetRules.BlockScope, budgetRules.APIWarning, source)
	if err := writeColumns(&summary, footer); err != nil {
		return err
	}
	if calibratedCount == 0 {
		fmt.Fprintf(&summary, "No routes calibrated. Base thresholds unchanged. Collect at least %d window samples per route with records.\n", *minSamples)
	}
	raw, err := json.Marshal(overrides)
	if err != nil {
		return err
	}
	if err = updateBudget(packs, map[string]json.RawMessage{"route_overrides": raw}); err != nil {
		return err
	}
	if err = publishBehaviors(*dest, packs["behaviors.json"].Data, *dir == ""); err != nil {
		return err
	}
	_, err = summary.WriteTo(os.Stderr)
	return err
}

// Change only the requested D10 fields and validate the exact bytes to publish.
func updateBudget(packs fstest.MapFS, fields map[string]json.RawMessage) error {
	var doc, budget map[string]json.RawMessage
	if json.Unmarshal(packs["behaviors.json"].Data, &doc) != nil || json.Unmarshal(doc["d10_exfil_budget"], &budget) != nil || budget == nil {
		return invalid
	}
	for key, value := range fields {
		budget[key] = value
	}
	var err error
	doc["d10_exfil_budget"], err = json.Marshal(budget)
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	packs["behaviors.json"].Data = data
	if _, err = rules.Compile(packs); err != nil {
		return fmt.Errorf("%w: generated rules failed validation", invalid)
	}
	return nil
}

// Publish only complete, precompiled bytes. A simultaneous SIGHUP sees the
// old or new file, and the temporary name is ignored by the rules loader.
func publishBehaviors(dest string, data []byte, embeddedDefaults bool) (err error) {
	if dest == "" || dest == "-" {
		_, err = os.Stdout.Write(data)
		return err
	}
	info, err := os.Lstat(dest)
	if err == nil {
		if !info.Mode().IsRegular() {
			return invalid
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if embeddedDefaults && (err == nil || strings.HasSuffix(dest, "behaviors.json")) {
		if _, err := fmt.Fprintln(os.Stderr, "trailglass: warning: --rules-dir not set; generating from embedded defaults (pass --rules-dir DIR to preserve custom exemptions, MCP rules and thresholds)"); err != nil {
			return err
		}
	}
	tmp, err := os.CreateTemp(filepath.Dir(dest), ".trailglass-learn-*")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, os.Remove(tmp.Name()))
		}
	}()
	if err = tmp.Chmod(0600); err == nil {
		_, err = tmp.Write(data)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if err = errors.Join(err, tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), dest)
}
