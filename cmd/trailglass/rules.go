package main

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/0xauditx/trailglass/internal/config"
	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/event"
	"github.com/0xauditx/trailglass/internal/fingerprint"
	"github.com/0xauditx/trailglass/internal/inspect"
	"github.com/0xauditx/trailglass/internal/live"
	"github.com/0xauditx/trailglass/internal/rules"
	"github.com/0xauditx/trailglass/internal/shield"
	"github.com/0xauditx/trailglass/internal/store"
)

type ruleInput struct {
	method, path, ua, ja4 string
	headers               http.Header
	body, bodyFile        *string
	runtimeConfig         string
	edge                  shield.Config
	response              ruleResponse
}

func (in *ruleInput) addHeader(raw string) error {
	name, value, ok := strings.Cut(raw, ":")
	if !ok || name == "" || strings.ContainsAny(raw, "\r\n") {
		return invalid
	}
	for _, c := range name {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("!#$%&'*+-.^_`|~", c)) {
			return invalid
		}
	}
	for _, c := range value {
		if c < 32 && c != '\t' || c == 127 {
			return invalid
		}
	}
	in.headers.Add(name, strings.TrimSpace(value))
	return nil
}

func rulesCommand(args []string, out io.Writer) error {
	if len(args) == 0 || (args[0] != "list" && args[0] != "test") {
		return invalid
	}
	f := flags("rules " + args[0])
	dir := f.String("rules-dir", "", "rule pack override directory")
	asJSON := f.Bool("json", false, "emit JSON")
	in := ruleInput{headers: make(http.Header)}
	if args[0] == "test" {
		f.StringVar(&in.runtimeConfig, "runtime-config", "", "offline runtime JSON (assumes trusted session headers)")
		f.StringVar(&in.method, "method", "GET", "HTTP method")
		f.StringVar(&in.path, "path", "/api/v1/internal/tokens", "request path")
		f.StringVar(&in.ua, "ua", "", "User-Agent")
		f.StringVar(&in.ja4, "ja4", "unknown", "JA4 fingerprint")
		f.Func("body", "inline POST body (max 64 KiB)", func(v string) error { in.body = &v; return nil })
		f.Func("body-file", "POST body file (max 64 KiB, no stdin)", func(v string) error { in.bodyFile = &v; return nil })
		f.StringVar(&in.response.file, "response-body", "", "local response file (max 16 MiB, no symlinks)")
		f.StringVar(&in.response.media, "response-content-type", "", "override MIME type inferred from file extension (default JSON)")
		f.StringVar(&in.response.encoding, "response-content-encoding", "identity", "response encoding (identity or gzip, others metered only)")
		f.IntVar(&in.response.copies, "response-copies", 1, "copies to project in an empty window (1..10000)")
		f.Func("header", "request header (Key: Value), repeatable", in.addHeader)
		f.BoolVar(&in.edge.EnableSimulatedWrites, "enable-simulated-writes", false, "include simulated write decoys")
	}
	if err := parse(f, args[1:]); err != nil {
		return err
	}
	set := explicitFlags(f)
	if !set["response-content-type"] {
		switch strings.ToLower(filepath.Ext(in.response.file)) {
		case ".csv":
			in.response.media = "text/csv"
		case ".sse":
			in.response.media = "text/event-stream"
		case ".ndjson", ".jsonl":
			in.response.media = "application/x-ndjson"
		default:
			in.response.media = "application/json"
		}
	}
	if err := in.response.validate(set); err != nil {
		return err
	}
	if set["runtime-config"] {
		if in.runtimeConfig == "" {
			return invalid
		}
		data, err := readSmall(in.runtimeConfig, 1<<20)
		if err != nil {
			return err
		}
		// Only project request settings. Never open stores or load deployment keys.
		r, err := config.LoadRuntime(bytes.NewReader(data))
		clear(data)
		if err != nil {
			return invalid
		}
		if set["rules-dir"] {
			r.RulesDir = *dir
		}
		if set["enable-simulated-writes"] {
			r.EnableSimulatedWrites = in.edge.EnableSimulatedWrites
		}
		*dir = r.RulesDir
		in.edge, err = edgeConfig(r)
		if err != nil {
			return err
		}
	}
	pack, err := rules.Load(*dir)
	if err != nil {
		return fmt.Errorf("%w: rule packs", invalid)
	}
	if args[0] == "list" {
		return listRules(out, pack, *asJSON)
	}
	if in.bodyFile != nil {
		if in.body != nil || *in.bodyFile == "-" {
			return invalid
		}
		body, err := readRuleBody(*in.bodyFile)
		if err != nil {
			return err
		}
		in.body = &body
	}
	if in.body != nil && (in.method != http.MethodPost || len(*in.body) > maxRuleBody) {
		return invalid
	}
	return testRules(out, pack, in, *asJSON)
}

const maxRuleBody = 64 << 10

func readRuleBody(name string) (string, error) {
	info, err := os.Stat(name)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxRuleBody {
		return "", fmt.Errorf("%w: expected a regular body file up to 64 KiB", invalid)
	}
	file, err := os.Open(name)
	if err != nil {
		return "", fmt.Errorf("%w: cannot open body file", invalid)
	}
	data, readErr := io.ReadAll(io.LimitReader(file, maxRuleBody+1))
	if errors.Join(readErr, file.Close()) != nil || len(data) > maxRuleBody {
		return "", fmt.Errorf("%w: cannot read body file within 64 KiB", invalid)
	}
	return string(data), nil
}

const maxRuleResponse = 16 << 20

type ruleResponse struct {
	file, media, encoding string
	copies                int
}

func (r ruleResponse) validate(set map[string]bool) error {
	if !set["response-body"] {
		for _, name := range []string{"response-content-type", "response-content-encoding", "response-copies"} {
			if set[name] {
				return usageError("--" + name + " requires --response-body")
			}
		}
		return nil
	}
	if r.file == "" || r.file == "-" || strings.Contains(r.file, "://") {
		return usageError("--response-body requires a regular local file")
	}
	if r.copies < 1 || r.copies > 10000 {
		return usageError("--response-copies must be between 1 and 10000")
	}
	if media, _, err := mime.ParseMediaType(r.media); err != nil || !strings.Contains(media, "/") || strings.ContainsAny(r.media, "\r\n") {
		return usageError("--response-content-type requires a valid media type")
	}
	if strings.TrimSpace(r.encoding) == "" || strings.ContainsAny(r.encoding, "\r\n") {
		return usageError("--response-content-encoding requires an encoding")
	}
	return nil
}

func (r ruleResponse) inspect(req *http.Request, budget rules.ExfilBudget) (inspect.Summary, error) {
	var sum inspect.Summary
	const bounds = usageError("--response-body must be a regular file up to 16 MiB (no symlinks)")
	info, err := os.Lstat(r.file)
	if err != nil {
		return sum, errors.New("cannot stat response file")
	}
	if !info.Mode().IsRegular() || info.Size() > maxRuleResponse {
		return sum, bounds
	}
	file, err := os.Open(r.file)
	if err != nil {
		return sum, errors.New("cannot open response file")
	}
	opened, err := file.Stat()
	if err != nil || !os.SameFile(info, opened) || !opened.Mode().IsRegular() || opened.Size() > maxRuleResponse {
		if closeErr := file.Close(); err != nil || closeErr != nil {
			return sum, errors.New("cannot verify response file")
		}
		return sum, bounds
	}

	resp := &http.Response{StatusCode: http.StatusOK, Request: req, Header: make(http.Header), Body: file}
	resp.Header.Set("Content-Type", r.media)
	resp.Header.Set("Content-Encoding", r.encoding)
	inspect.WrapBody(resp, inspect.Options{
		CollectionKeys: budget.CollectionKeys, DefaultCollectionMode: budget.DefaultCollectionMode,
		SensitiveKeys: budget.SensitiveKeys,
	}, func(s inspect.Summary) { sum = s })
	// Bound the drain even if the file grows after Stat, including for HEAD.
	n, readErr := io.Copy(io.Discard, io.LimitReader(resp.Body, maxRuleResponse+1))
	if errors.Join(readErr, resp.Body.Close()) != nil {
		return sum, errors.New("cannot read or close response file")
	}
	if n > maxRuleResponse {
		return sum, bounds
	}
	return sum, nil
}

type d10Projection struct {
	Window           string `json:"window"`
	Copies           int    `json:"copies"`
	Records          int64  `json:"records"`
	Bytes            int64  `json:"bytes"`
	ChallengeAtCopy  *int   `json:"challenge_at_copy"`
	BlockAtCopy      *int   `json:"block_at_copy"`
	Threshold        string `json:"threshold"`
	Trigger          string `json:"trigger"`
	SubsequentStatus *int   `json:"subsequent_status"`
	PagesModeled     bool   `json:"pages_modeled"`
}

func projectD10(sum inspect.Summary, copies int, limits rules.Limits, budget rules.ExfilBudget, blockStatus int) d10Projection {
	// At most 10,000 copies of 16 MiB wire / 256 KiB expanded inspection.
	// Both products fit in int64, even with one record per expanded byte.
	p := d10Projection{
		Window: time.Duration(budget.Window).String(), Copies: copies, Threshold: "none",
		Records: int64(sum.RecordCount) * int64(copies), Bytes: sum.BytesObserved * int64(copies),
	}
	reached := func(records int, wire int64) (*int, string) {
		// Divide only reached, positive limits. Subtract before rounding up
		// so even a MaxInt64 byte ceiling cannot overflow.
		var at int
		var trigger string
		if records > 0 && p.Records >= int64(records) {
			at, trigger = 1+(records-1)/sum.RecordCount, "records"
		}
		if wire > 0 && p.Bytes >= wire {
			k := int(1 + (wire-1)/sum.BytesObserved)
			if at == 0 {
				at, trigger = k, "bytes"
			} else {
				at, trigger = min(at, k), "records+bytes"
			}
		}
		if at == 0 {
			return nil, ""
		}
		return &at, trigger
	}
	p.ChallengeAtCopy, p.Trigger = reached(limits.ChallengeRecords, limits.ChallengeBytes)
	var blockTrigger string
	p.BlockAtCopy, blockTrigger = reached(limits.BlockRecords, limits.BlockBytes)
	switch {
	case p.BlockAtCopy != nil:
		p.Threshold, p.Trigger, p.SubsequentStatus = "block", blockTrigger, &blockStatus
	case p.ChallengeAtCopy != nil:
		p.Threshold = "challenge"
		if budget.APIWarning == "pow" {
			status := http.StatusTooManyRequests
			p.SubsequentStatus = &status
		}
	}
	return p
}

func (p d10Projection) writeText(buf *strings.Builder, sum inspect.Summary, media, prefix string, l rules.Limits, budget rules.ExfilBudget) {
	field := func(label string, v any) { fmt.Fprintf(buf, "  %-27s %v\n", label, v) }
	fmt.Fprintln(buf, "\nResponse inspection")
	field("Media type", media)
	records := "Records"
	if sum.Truncated {
		records = "Records (observed)"
	}
	field(records, sum.RecordCount)
	field("Wire bytes", sum.BytesObserved)
	field("Sensitive key hits", sum.SensitiveKeyHits)
	field("Sensitive field density", fmt.Sprintf("%.2f%%", 100*sum.SensitiveFieldDensity))
	field("Truncated", sum.Truncated)
	field("Skipped", cmp.Or(sum.SkippedReason, "none"))
	if sum.Truncated {
		fmt.Fprintln(buf, "  Only complete records in the inspected prefix are counted.")
		if sum.RecordCount == 0 {
			fmt.Fprintln(buf, "  No complete records. Check --response-content-type against the file format.")
		}
	}
	if sum.SkippedReason != "" {
		fmt.Fprintln(buf, "  Record inspection skipped. Only observed wire bytes count.")
	}

	fmt.Fprintln(buf, "\nD10 Export budget")
	field("Matched prefix", cmp.Or(prefix, "(default)"))
	field("Window", p.Window)
	field("Block scope", budget.BlockScope)
	field("API warning", budget.APIWarning)
	limits := func(records, pages int, wire int64) string {
		b := "no byte limit"
		if wire > 0 {
			b = fmt.Sprintf("%d bytes", wire)
		}
		return fmt.Sprintf("%d records · %d pages · %s", records, pages, b)
	}
	field("Challenge limits", limits(l.ChallengeRecords, l.ChallengePages, l.ChallengeBytes))
	field("Block limits", limits(l.BlockRecords, l.BlockPages, l.BlockBytes))

	unit := "copies"
	if p.Copies == 1 {
		unit = "copy"
	}
	fmt.Fprintf(buf, "\nProjection · %d %s · empty window\n", p.Copies, unit)
	field("Records", p.Records)
	field("Wire bytes", p.Bytes)
	at := func(k *int) string {
		if k == nil {
			return "not reached"
		}
		return fmt.Sprintf("copy %d", *k)
	}
	field("Warning/Challenge reached", at(p.ChallengeAtCopy))
	field("Block threshold reached", at(p.BlockAtCopy))
	next := "200 Allowed"
	switch {
	case p.Threshold == "block":
		next = "403 Identity blocked"
		if *p.SubsequentStatus == http.StatusTooManyRequests {
			next = "429 Route limited"
		}
	case p.Threshold == "challenge":
		next = "200 Allowed (observe only)"
		if p.SubsequentStatus != nil {
			next = "429 PoW challenge"
		}
	}
	field("Subsequent request", next)
	fmt.Fprintln(buf, "  Pages are not modeled. Delivered responses are not interrupted.")
}

func listRules(out io.Writer, pack *rules.Snapshot, asJSON bool) error {
	profiles, decoys, b := pack.Profiles(), pack.Decoys(true), pack.Behaviors()
	p, m, e := b.PathSweep, b.MultiToolchain, b.ExfilBudget
	g := b.MCPGuard
	const requiredBehaviors, totalBehaviors = 3, 4
	if asJSON {
		// Window implements text decoding only. Use the same duration strings as the pack.
		return json.NewEncoder(out).Encode(map[string]any{
			"version": pack.Version(), "sha256": pack.Hash(),
			// Keep the v2 required-section count stable for existing consumers.
			"counts":   map[string]int{"profiles": len(profiles), "behaviors": requiredBehaviors, "behaviors_total": totalBehaviors, "decoys": len(decoys)},
			"profiles": profiles, "decoys": decoys, "behaviors": map[string]any{
				"d08_path_sweep": struct {
					rules.PathSweep
					Window string `json:"window"`
				}{p, time.Duration(p.Window).String()},
				"d09_multi_toolchain": struct {
					rules.MultiToolchain
					Window string `json:"window"`
				}{m, time.Duration(m.Window).String()},
				"d10_exfil_budget": struct {
					rules.ExfilBudget
					Window string `json:"window"`
				}{e, time.Duration(e.Window).String()},
				"d11_mcp_guard": struct {
					rules.MCPGuard
					Window string `json:"window"`
				}{g, time.Duration(g.Window).String()},
			},
		})
	}
	var buf strings.Builder
	fmt.Fprintf(&buf, "Rule pack %s\nSHA-256 %s\n%d profiles · %d behaviors · %d decoys\n\nBehaviors\n", pack.Version(), pack.Hash(), len(profiles), totalBehaviors, len(decoys))
	fmt.Fprintf(&buf, "  D10 Export budget  %s\n      %s\n", time.Duration(e.Window), formatLimits(e.Limits))
	fmt.Fprintf(&buf, "      block_scope=%s  api_warning=%s\n", e.BlockScope, e.APIWarning)
	fmt.Fprintf(&buf, "      max_inflight=%d  graphql_aliases=%d  block_introspection=%t\n", e.MaxInflightPerScope, e.GraphQLMaxAliases, e.GraphQLBlockIntrospection)
	for _, override := range e.RouteOverrides {
		fmt.Fprintf(&buf, "      Route prefix  %s\n      %s\n", override.PathPrefix, formatLimits(override.Limits))
	}
	fmt.Fprintf(&buf, "  D11 MCP guard  %s\n", time.Duration(g.Window))
	fmt.Fprintf(&buf, "      max_batch_size=%d  batch_block_above=%d\n", g.MaxBatchSize, 2*g.MaxBatchSize)
	fmt.Fprintf(&buf, "      challenge_tool_calls=%d  block_tool_calls=%d\n", g.ChallengeToolCalls, g.BlockToolCalls)
	fmt.Fprintf(&buf, "      challenge_resource_reads=%d  block_resource_reads=%d\n", g.ChallengeResourceReads, g.BlockResourceReads)
	fmt.Fprintf(&buf, "      challenge_enum_calls=%d  sensitive_tool_block_calls=%d\n", g.ChallengeEnumCalls, g.SensitiveToolBlockCalls)
	fmt.Fprintf(&buf, "      sensitive_tools=%s\n", g.SensitiveTools)
	fmt.Fprintf(&buf, "  D08 Path sweep  %s\n", time.Duration(p.Window))
	fmt.Fprintf(&buf, "      challenge=%d paths/%d errors  block=%d paths/%d errors\n", p.ChallengePaths, p.ChallengeErrors, p.BlockPaths, p.BlockErrors)
	fmt.Fprintf(&buf, "      discount_429=%t  max_paths=%d\n", p.Discount429, p.MaxTrackedPathsPerScope)
	fmt.Fprintf(&buf, "  D09 Multi-toolchain  %s\n", time.Duration(m.Window))
	fmt.Fprintf(&buf, "      families=%d  action=%s\n      require_non_browser=%t  scanner_plus_browser=%t\n", m.MinDistinctFamilies, m.Action, m.RequireNonBrowserFamily, m.ScannerPlusBrowserChallenge)
	fmt.Fprintln(&buf, "\nProfiles")
	for _, profile := range profiles {
		if profile.JA4C != "" {
			fmt.Fprintf(&buf, "  %-24s JA4_c=%s  stack=%s\n", profile.ID, profile.JA4C, profile.Stack)
			continue
		}
		h := profile.Header
		if h == "" {
			h = "User-Agent"
		}
		fmt.Fprintf(&buf, "  %-24s family=%s\n      %s %s %q\n", profile.ID, profile.Family, h, profile.Match, profile.Value)
	}
	fmt.Fprintln(&buf, "\nDecoy routes")
	for _, d := range decoys {
		fmt.Fprintf(&buf, "  %-9s %s\n      %d  %s  simulated_write=%t\n", strings.Join(d.Methods, ","), d.Path, d.StatusCode, d.TemplateKind, d.SimulatedWrite)
	}
	return writeColumns(out, buf.String())
}

func formatLimits(l rules.Limits) string {
	text := fmt.Sprintf("challenge=%d records/%d pages  block=%d records/%d pages", l.ChallengeRecords, l.ChallengePages, l.BlockRecords, l.BlockPages)
	if l.ChallengeBytes > 0 || l.BlockBytes > 0 {
		text += fmt.Sprintf("\n      challenge=%d bytes  block=%d bytes", l.ChallengeBytes, l.BlockBytes)
	}
	return text
}

// Mirror Shield's identity precedence without retaining a value or generating
// an identity reference. Offline session header samples model a trusted peer.
func ruleIdentityScope(req *http.Request, cfg shield.Config) enforce.Scope {
	if name := cfg.SessionHeader; name != "" && !strings.EqualFold(name, "Mcp-Session-Id") &&
		len(req.Header.Values(name)) == 1 && event.ValidRef(req.Header.Get(name)) {
		return enforce.Session
	}
	if cfg.SessionCookie != "" {
		if cookie, err := req.Cookie(cfg.SessionCookie); err == nil && cookie.Value != "" {
			return enforce.Session
		}
	}
	for _, name := range cfg.CredentialHeaders {
		if strings.EqualFold(name, "Mcp-Session-Id") {
			continue
		}
		for _, value := range req.Header.Values(name) {
			value = strings.TrimSpace(value)
			if value == "" || strings.EqualFold(name, "Authorization") &&
				(strings.EqualFold(value, "Bearer") || strings.EqualFold(value, "ApiKey") || strings.EqualFold(value, "Token")) {
				continue
			}
			return enforce.ScopeCredential
		}
	}
	return enforce.FingerprintNet
}

func testRules(out io.Writer, pack *rules.Snapshot, in ruleInput, asJSON bool) error {
	targetPath, _, _ := strings.Cut(in.path, "?")
	if in.method == "" || !strings.HasPrefix(in.path, "/") || strings.Contains(in.path, "#") || strings.Contains(targetPath, " ") || in.ja4 != "unknown" && !fingerprint.ParseJA4(in.ja4).Valid {
		return invalid
	}
	var body io.Reader
	if in.body != nil {
		body = strings.NewReader(*in.body)
	}
	req, err := http.NewRequest(in.method, in.path, body)
	if err != nil {
		return invalid
	}
	req.Header = in.headers
	if in.ua != "" {
		if len(req.Header.Values("User-Agent")) > 0 || strings.ContainsAny(in.ua, "\r\n") {
			return invalid
		}
		req.Header.Set("User-Agent", in.ua)
	}
	signals := fingerprint.MatchSignals(in.ja4, req.UserAgent(), req, pack.Profiles())
	mismatch, reasons := fingerprint.HeaderMismatch(in.ja4, req.UserAgent(), req)
	keys := store.EphemeralKeys()
	decoy, err := enforce.NewDecoyWithRules(keys.ActiveKeyID, map[string][]byte{keys.ActiveKeyID: keys.HoneySignKey}, keys.HoneyRefKey, in.edge.DecoyRoutes(pack, true))
	if err != nil {
		return invalid
	}
	matched, write, route := decoy.Match(req.Method, path.Clean(req.URL.Path))
	b := pack.DetectorRules()
	var facts live.RequestFacts
	facts.RouteTemplate, _ = live.NormalizePathTemplate(req.URL.Path, in.edge.Templates...)
	status := http.StatusForbidden
	if b.ExfilBudget.BlockScope == "route" {
		status = http.StatusTooManyRequests
	}
	var usage live.MCPUsage
	var graphqlReason, mcpReason string
	var graphqlAction, mcpAction enforce.Action
	graphqlPath := strings.Contains(strings.ToLower(req.URL.Path), "graphql") || slices.Contains(in.edge.GraphQLPaths, req.URL.Path)
	graphqlGET := req.Method == http.MethodGet && graphqlPath && req.URL.Query().Has("query")
	inspectRequest := in.body != nil || graphqlGET
	if inspectRequest {
		// Mirror the live inspection limit, even for larger CLI inputs.
		opts := inspect.RequestOptions{MaxBodyBytes: 16 << 10, GraphQLPaths: in.edge.GraphQLPaths, MCPPaths: in.edge.MCPPaths}
		facts.SetRequestSignals(inspect.InspectRequestWithOptions(req, opts, pack.MatchMCPTool))
		if req.Body != nil {
			if err := req.Body.Close(); err != nil {
				return err
			}
		}
		usage = facts.MCPUsage(b.MCPGuard)
		graphqlReason = facts.GraphQLReason(b.ExfilBudget)
		mcpReason = usage.Reason(b.MCPGuard)
		graphqlAction, _ = enforce.Resolve(enforce.ModeEnforce, graphqlReason, true, false)
		mcpAction, _ = enforce.Resolve(enforce.ModeEnforce, mcpReason, true, false)
		if facts.MCPAdvisory(mcpReason, b.ExfilBudget) {
			mcpAction = enforce.ActionAllow
		}
	}
	prefix, limits := live.EffectiveLimitsForRoute(facts.RouteTemplate, b.ExfilBudget)
	var sum inspect.Summary
	var projection d10Projection
	hasResponse := in.response.file != ""
	if hasResponse {
		sum, err = in.response.inspect(req, b.ExfilBudget)
		if err != nil {
			return err
		}
		projection = projectD10(sum, in.response.copies, limits, b.ExfilBudget, status)
	}
	if asJSON {
		report := map[string]any{
			"version": pack.Version(), "sha256": pack.Hash(),
			"matched_profiles": append([]string{}, signals.MatchedProfileIDs...), "tool_family": signals.ToolFamily,
			"scanner_detected": signals.ScannerDetected, "ja4_c": signals.JA4C, "stack_mismatch": signals.StackMismatch,
			"proxy_mitm_suspected": signals.ProxyMITMSuspected, "header_mismatch": mismatch,
			"reasons": append(append([]string{}, signals.Reasons...), reasons...),
			"decoy":   matched, "decoy_template": route.TemplateKind, "simulated_write": write, "d10_limits": limits,
		}
		if hasResponse {
			report["response"] = map[string]any{
				"bytes_observed": sum.BytesObserved, "record_count": sum.RecordCount,
				"sensitive_key_hits": sum.SensitiveKeyHits, "sensitive_field_density": sum.SensitiveFieldDensity,
				"truncated": sum.Truncated, "skipped_reason": sum.SkippedReason,
			}
			report["d10_projection"] = projection
		}
		if in.runtimeConfig != "" || hasResponse {
			report["matched_prefix"] = prefix
			report["block_scope"] = b.ExfilBudget.BlockScope
			report["api_warning"] = b.ExfilBudget.APIWarning
			report["predicted_exhaustion_status"] = status
		}
		if in.runtimeConfig != "" {
			report["identity_scope"] = ruleIdentityScope(req, in.edge)
		}
		if inspectRequest {
			report["d10_graphql"] = map[string]any{
				"aliases": facts.GraphQLAliases, "introspection": facts.GraphQLIntrospection, "action": graphqlAction, "reason": graphqlReason,
			}
		}
		if in.body != nil {
			report["d11_mcp"] = map[string]any{
				"detected": facts.MCPDetected, "batch_size": usage.BatchSize, "tool_calls": usage.ToolCalls, "resource_reads": usage.ResourceReads,
				"enum_calls": usage.EnumCalls, "sensitive_tool_calls": usage.SensitiveCalls, "blocked_tool": usage.BlockedTool,
				"truncated": facts.MCPTruncated, "action": mcpAction, "reason": mcpReason,
			}
		}
		return json.NewEncoder(out).Encode(report)
	}
	var buf strings.Builder
	fmt.Fprintf(&buf, "Matched profiles %v\nTool family %s  scanner=%t\nJA4_c=%s  contradiction=%t  proxy_mitm_suspected=%t\nHeader mismatch=%t  reasons=%v\nDecoy=%t  simulated_write=%t  template=%s\nD10  %s\n",
		signals.MatchedProfileIDs, signals.ToolFamily, signals.ScannerDetected, signals.JA4C, signals.StackMismatch, signals.ProxyMITMSuspected, mismatch, append(signals.Reasons, reasons...), matched, write, route.TemplateKind, formatLimits(limits))
	if in.runtimeConfig != "" {
		fmt.Fprintf(&buf, "     matched_prefix=%q  block_scope=%s  api_warning=%s\n     identity_scope=%s  predicted_exhaustion_status=%d\n",
			prefix, b.ExfilBudget.BlockScope, b.ExfilBudget.APIWarning, ruleIdentityScope(req, in.edge), status)
	}
	if inspectRequest {
		fmt.Fprintf(&buf, "Single request (enforce, empty windows)\nD10 GraphQL  aliases=%d  introspection=%t  action=%s  reason=%s\n", facts.GraphQLAliases, facts.GraphQLIntrospection, graphqlAction, graphqlReason)
	}
	if in.body != nil {
		fmt.Fprintf(&buf, "D11 MCP  detected=%t  batch_size=%d  tool_calls=%d  resource_reads=%d  enum_calls=%d  sensitive_tool_calls=%d  blocked_tool=%t  truncated=%t  action=%s  reason=%s\n",
			facts.MCPDetected, usage.BatchSize, usage.ToolCalls, usage.ResourceReads, usage.EnumCalls, usage.SensitiveCalls, usage.BlockedTool, facts.MCPTruncated, mcpAction, mcpReason)
	}
	if hasResponse {
		// Do not echo arbitrary MIME parameters such as filenames or boundaries.
		media, _, _ := mime.ParseMediaType(in.response.media)
		projection.writeText(&buf, sum, media, prefix, limits, b.ExfilBudget)
		return writeColumns(out, buf.String())
	}
	_, err = io.WriteString(out, buf.String())
	return err
}
