package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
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
		f.Func("header", "request header (Key: Value), repeatable", in.addHeader)
		f.BoolVar(&in.edge.EnableSimulatedWrites, "enable-simulated-writes", false, "include simulated write decoys")
	}
	if err := parse(f, args[1:]); err != nil {
		return err
	}
	set := explicitFlags(f)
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
	fmt.Fprintf(&buf, "Rule pack %s\nSHA-256 %s\n%d profiles · %d behaviors · %d decoys\n\nProfiles\n", pack.Version(), pack.Hash(), len(profiles), totalBehaviors, len(decoys))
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
	fmt.Fprintf(&buf, "\nBehaviors\n  D08 Path sweep  %s\n", time.Duration(p.Window))
	fmt.Fprintf(&buf, "      challenge=%d paths/%d errors  block=%d paths/%d errors\n", p.ChallengePaths, p.ChallengeErrors, p.BlockPaths, p.BlockErrors)
	fmt.Fprintf(&buf, "      discount_429=%t  max_paths=%d\n", p.Discount429, p.MaxTrackedPathsPerScope)
	fmt.Fprintf(&buf, "  D09 Multi-toolchain  %s\n", time.Duration(m.Window))
	fmt.Fprintf(&buf, "      families=%d  action=%s\n      require_non_browser=%t  scanner_plus_browser=%t\n", m.MinDistinctFamilies, m.Action, m.RequireNonBrowserFamily, m.ScannerPlusBrowserChallenge)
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

func ruleLimits(rawPath string, templates []string, budget rules.ExfilBudget) (rules.Limits, string) {
	route, _ := live.NormalizePathTemplate(rawPath, templates...)
	limits, prefix := budget.Limits, ""
	for _, o := range budget.RouteOverrides {
		if len(o.PathPrefix) > len(prefix) && strings.HasPrefix(route, o.PathPrefix) {
			limits, prefix = o.Limits, o.PathPrefix
		}
	}
	return limits, prefix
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
	limits, prefix := ruleLimits(req.URL.Path, in.edge.Templates, b.ExfilBudget)
	status := http.StatusForbidden
	if b.ExfilBudget.BlockScope == "route" {
		status = http.StatusTooManyRequests
	}
	var facts live.RequestFacts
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
		if in.runtimeConfig != "" {
			report["matched_prefix"] = prefix
			report["block_scope"] = b.ExfilBudget.BlockScope
			report["api_warning"] = b.ExfilBudget.APIWarning
			report["identity_scope"] = ruleIdentityScope(req, in.edge)
			report["predicted_exhaustion_status"] = status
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
	_, err = fmt.Fprintf(out, "Matched profiles %v\nTool family %s  scanner=%t\nJA4_c=%s  contradiction=%t  proxy_mitm_suspected=%t\nHeader mismatch=%t  reasons=%v\nDecoy=%t  simulated_write=%t  template=%s\nD10  %s\n",
		signals.MatchedProfileIDs, signals.ToolFamily, signals.ScannerDetected, signals.JA4C, signals.StackMismatch, signals.ProxyMITMSuspected, mismatch, append(signals.Reasons, reasons...), matched, write, route.TemplateKind, formatLimits(limits))
	if err == nil && in.runtimeConfig != "" {
		_, err = fmt.Fprintf(out, "     matched_prefix=%q  block_scope=%s  api_warning=%s\n     identity_scope=%s  predicted_exhaustion_status=%d\n",
			prefix, b.ExfilBudget.BlockScope, b.ExfilBudget.APIWarning, ruleIdentityScope(req, in.edge), status)
	}
	if err != nil || !inspectRequest {
		return err
	}
	_, err = fmt.Fprintf(out, "Single request (enforce, empty windows)\nD10 GraphQL  aliases=%d  introspection=%t  action=%s  reason=%s\n", facts.GraphQLAliases, facts.GraphQLIntrospection, graphqlAction, graphqlReason)
	if err != nil || in.body == nil {
		return err
	}
	_, err = fmt.Fprintf(out, "D11 MCP  detected=%t  batch_size=%d  tool_calls=%d  resource_reads=%d  enum_calls=%d  sensitive_tool_calls=%d  blocked_tool=%t  truncated=%t  action=%s  reason=%s\n",
		facts.MCPDetected, usage.BatchSize, usage.ToolCalls, usage.ResourceReads, usage.EnumCalls, usage.SensitiveCalls, usage.BlockedTool, facts.MCPTruncated, mcpAction, mcpReason)
	return err
}
