package rules

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"path"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/0xauditx/trailglass/internal/event"
	"github.com/0xauditx/trailglass/internal/fingerprint"
	"github.com/0xauditx/trailglass/internal/inspect"
)

type Window time.Duration

func (w *Window) UnmarshalText(text []byte) error {
	d, err := time.ParseDuration(string(text))
	if err != nil || d < time.Second || d > 24*time.Hour {
		return errors.New("window must be between 1s and 24h")
	}
	*w = Window(d)
	return nil
}

type Behaviors struct {
	Exemptions     []Exemption    `json:"exemptions,omitempty"`
	PathSweep      PathSweep      `json:"d08_path_sweep"`
	MultiToolchain MultiToolchain `json:"d09_multi_toolchain"`
	ExfilBudget    ExfilBudget    `json:"d10_exfil_budget"`
	MCPGuard       MCPGuard       `json:"d11_mcp_guard"`
}

const (
	defaultChallengeReads = 20
	defaultBlockReads     = 40
)

type MCPGuard struct {
	ChallengeResourceReads  int          `json:"challenge_resource_reads,omitempty"`
	BlockResourceReads      int          `json:"block_resource_reads,omitempty"`
	Window                  Window       `json:"window"`
	MaxBatchSize            int          `json:"max_batch_size"`
	ChallengeToolCalls      int          `json:"challenge_tool_calls"`
	BlockToolCalls          int          `json:"block_tool_calls"`
	ChallengeEnumCalls      int          `json:"challenge_enum_calls"`
	SensitiveTools          ToolPatterns `json:"sensitive_tools"`
	SensitiveToolBlockCalls int          `json:"sensitive_tool_block_calls"`
	BlockedTools            ToolPatterns `json:"blocked_tools"`
}

// Keep the shared pattern lists immutable across copies of a rule snapshot.
type ToolPatterns struct{ values []string }

func (p ToolPatterns) String() string { return strings.Join(p.values, ",") }

func (p ToolPatterns) MarshalJSON() ([]byte, error) { return json.Marshal(p.values) }

func (p *ToolPatterns) UnmarshalJSON(data []byte) error {
	var values []string
	if err := json.Unmarshal(data, &values); err != nil {
		return err
	}
	if len(values) > 128 {
		return errors.New("too many d11 tool patterns")
	}
	for i, v := range values {
		if v == "" || len(v) > 64 || strings.ToLower(v) != v || strings.TrimSpace(v) != v ||
			strings.IndexFunc(v, unicode.IsControl) >= 0 || slices.Contains(values[:i], v) {
			return errors.New("invalid or duplicate d11 tool pattern")
		}
	}
	p.values = values
	return nil
}

// MatchTool counts a call only once even when multiple sensitive patterns match.
func (g MCPGuard) MatchTool(name string) (blocked, sensitive bool) {
	name = strings.ToLower(name)
	blocked = slices.Contains(g.BlockedTools.values, name)
	for _, pattern := range g.SensitiveTools.values {
		if strings.Contains(name, pattern) {
			return blocked, true
		}
	}
	return blocked, false
}

// MatchMCPTool avoids copying unrelated route overrides for each overflow call.
func (s *Snapshot) MatchMCPTool(name string) (bool, bool) {
	return s.behaviors.MCPGuard.MatchTool(name)
}

// An omitted D11 section gets defaults. An explicit section must be complete.
func (g *MCPGuard) UnmarshalJSON(data []byte) error {
	type guard MCPGuard
	v := guard{ChallengeResourceReads: defaultChallengeReads, BlockResourceReads: defaultBlockReads}
	if err := decode(data, &v); err != nil {
		return err
	}
	if v.Window == 0 || v.MaxBatchSize < 1 || v.MaxBatchSize > 1_000_000 ||
		!ordered(v.ChallengeResourceReads, v.BlockResourceReads, 1_000_000) ||
		!ordered(v.ChallengeToolCalls, v.BlockToolCalls, 1_000_000) ||
		v.ChallengeEnumCalls < 1 || v.ChallengeEnumCalls > 1_000_000 ||
		v.SensitiveToolBlockCalls < 1 || v.SensitiveToolBlockCalls > 1_000_000 ||
		v.SensitiveTools.values == nil || v.BlockedTools.values == nil ||
		len(v.SensitiveTools.values)+len(v.BlockedTools.values) > 128 {
		return errors.New("invalid d11 MCP guard")
	}
	*g = MCPGuard(v)
	return nil
}

type PathSweep struct {
	Window                  Window `json:"window"`
	ChallengePaths          int    `json:"challenge_paths"`
	ChallengeErrors         int    `json:"challenge_errors"`
	BlockPaths              int    `json:"block_paths"`
	BlockErrors             int    `json:"block_errors"`
	Discount429             bool   `json:"discount_429"`
	MaxTrackedPathsPerScope int    `json:"max_tracked_paths_per_scope"`
}

type MultiToolchain struct {
	Window                      Window `json:"window"`
	MinDistinctFamilies         int    `json:"min_distinct_families"`
	RequireNonBrowserFamily     bool   `json:"require_non_browser_family"`
	ScannerPlusBrowserChallenge bool   `json:"scanner_plus_browser_challenge"`
	Action                      string `json:"action"`
}

type Limits struct {
	ChallengeBytes   int64 `json:"challenge_bytes,omitempty"`
	BlockBytes       int64 `json:"block_bytes,omitempty"`
	ChallengeRecords int   `json:"challenge_records"`
	BlockRecords     int   `json:"block_records"`
	ChallengePages   int   `json:"challenge_pages"`
	BlockPages       int   `json:"block_pages"`
}

type RouteOverride struct {
	PathPrefix string `json:"path_prefix"`
	Limits
}

type ExfilBudget struct {
	BlockScope string `json:"block_scope,omitempty"`
	APIWarning string `json:"api_warning,omitempty"`
	Window     Window `json:"window"`
	Limits
	MaxInflightPerScope       int             `json:"max_inflight_per_scope"`
	GraphQLBlockIntrospection bool            `json:"graphql_block_introspection"`
	GraphQLMaxAliases         int             `json:"graphql_max_aliases"`
	DefaultCollectionMode     bool            `json:"-"`
	CollectionKeys            []string        `json:"collection_keys,omitempty"`
	SensitiveKeys             []string        `json:"sensitive_keys"`
	RouteOverrides            []RouteOverride `json:"route_overrides"`
}

func ordered(challenge, block, limit int) bool {
	return challenge > 0 && challenge < block && block <= limit
}

func (l Limits) valid() bool {
	return (l.ChallengeBytes == 0 && l.BlockBytes == 0 || l.ChallengeBytes > 0 && l.ChallengeBytes < l.BlockBytes) &&
		ordered(l.ChallengeRecords, l.BlockRecords, 1_000_000_000) && ordered(l.ChallengePages, l.BlockPages, 1_000_000)
}

func (b *Behaviors) validate() error {
	if b.MCPGuard.Window == 0 {
		b.MCPGuard = MCPGuard{
			Window: Window(time.Minute), MaxBatchSize: 10,
			ChallengeResourceReads: defaultChallengeReads, BlockResourceReads: defaultBlockReads,
			ChallengeToolCalls: 30, BlockToolCalls: 60, ChallengeEnumCalls: 6,
			SensitiveTools:          ToolPatterns{[]string{"export", "dump", "shell", "exec", "sql", "delete", "admin", "secret", "token"}},
			SensitiveToolBlockCalls: 5, BlockedTools: ToolPatterns{[]string{}},
		}
	}
	e := &b.ExfilBudget
	switch e.BlockScope {
	case "":
		e.BlockScope = "identity"
	case "identity", "route":
	default:
		return errors.New("invalid d10 block_scope")
	}
	switch e.APIWarning {
	case "":
		e.APIWarning = "pow"
	case "pow", "observe":
	default:
		return errors.New("invalid d10 api_warning")
	}
	p, m := b.PathSweep, b.MultiToolchain
	if p.Window == 0 || !p.Discount429 || p.MaxTrackedPathsPerScope > 4096 ||
		!ordered(p.ChallengePaths, p.BlockPaths, p.MaxTrackedPathsPerScope) ||
		!ordered(p.ChallengeErrors, p.BlockErrors, 1_000_000) {
		return errors.New("unsafe d08 path sweep limits or 429 policy")
	}
	if m.Window == 0 || m.MinDistinctFamilies < 2 || m.MinDistinctFamilies > 64 || !m.RequireNonBrowserFamily || m.Action != "challenge" {
		return errors.New("unsafe d09 multi-toolchain policy")
	}
	if e.Window == 0 || !e.Limits.valid() ||
		e.MaxInflightPerScope < 1 || e.MaxInflightPerScope > 4096 ||
		e.GraphQLMaxAliases < 1 || e.GraphQLMaxAliases > 4096 ||
		len(e.RouteOverrides) > 1024 || len(e.SensitiveKeys) == 0 || len(e.SensitiveKeys) > 256 {
		return errors.New("invalid d10 exfiltration budget")
	}
	if len(e.CollectionKeys) > 64 {
		return errors.New("too many collection keys")
	}
	if len(e.CollectionKeys) == 0 {
		e.DefaultCollectionMode = true
		e.CollectionKeys = inspect.DefaultCollectionKeys()
	}
	keys := map[string]bool{}
	for _, key := range e.CollectionKeys {
		if key == "" || strings.TrimSpace(key) != key || strings.ToLower(key) != key || strings.IndexFunc(key, unicode.IsControl) >= 0 || keys[key] {
			return errors.New("invalid or duplicate collection key")
		}
		keys[key] = true
	}
	clear(keys)
	for _, key := range e.SensitiveKeys {
		k := strings.ToLower(key)
		if strings.TrimSpace(k) == "" || len(key) > 128 || keys[k] {
			return errors.New("invalid or duplicate sensitive key")
		}
		keys[k] = true
	}
	routes := map[string]bool{}
	for _, r := range e.RouteOverrides {
		if !validPath(r.PathPrefix) || routes[r.PathPrefix] || !r.Limits.valid() {
			return fmt.Errorf("invalid or duplicate route budget %q", r.PathPrefix)
		}
		routes[r.PathPrefix] = true
	}
	return validateExemptions(b.Exemptions)
}

type Exemption struct {
	ID              string   `json:"id"`
	Methods         []string `json:"methods,omitempty"`
	Paths           []string `json:"paths,omitempty"`
	SourceCIDRs     []string `json:"source_cidrs,omitempty"`
	WorkloadClasses []string `json:"workload_classes,omitempty"`
	Detectors       []string `json:"detectors"`
	Reason          string   `json:"reason"`
	ExpiresAt       string   `json:"expires_at,omitempty"`

	prefixes []netip.Prefix
	expiry   time.Time
}

func validateExemptions(entries []Exemption) error {
	if len(entries) > 128 {
		return errors.New("too many exemptions")
	}
	seen := make(map[string]bool)
	for i := range entries {
		x := &entries[i]
		if !event.ValidRef(x.ID) || seen[x.ID] || strings.TrimSpace(x.Reason) == "" || utf8.RuneCountInString(x.Reason) > 256 || len(x.Detectors) == 0 {
			return fmt.Errorf("invalid or duplicate exemption at index %d", i)
		}
		seen[x.ID] = true
		for j, id := range x.Detectors {
			switch id {
			case "D01", "D02", "D04", "D05", "D07", "D08", "D09", "D10", "D11":
			default:
				return fmt.Errorf("invalid or protected detector in exemption %s", x.ID)
			}
			if slices.Contains(x.Detectors[:j], id) {
				return fmt.Errorf("duplicate detector in exemption %s", x.ID)
			}
		}
		for _, method := range x.Methods {
			if method == "" || method[0] < 'A' || method[0] > 'Z' || strings.IndexFunc(method, func(r rune) bool { return !(r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') }) >= 0 {
				return fmt.Errorf("invalid method in exemption %s", x.ID)
			}
		}
		for _, p := range x.Paths {
			base := strings.TrimSuffix(p, "/*")
			if !validPath(p) || strings.Contains(base, "*") || base == "" {
				return fmt.Errorf("invalid path in exemption %s", x.ID)
			}
		}
		for _, w := range x.WorkloadClasses {
			if !event.ValidRef(w) {
				return fmt.Errorf("invalid workload class in exemption %s", x.ID)
			}
		}
		scoped := len(x.Methods)+len(x.Paths)+len(x.WorkloadClasses) > 0
		for _, raw := range x.SourceCIDRs {
			prefix, err := netip.ParsePrefix(raw)
			if err != nil {
				return fmt.Errorf("invalid source CIDR in exemption %s", x.ID)
			}
			if prefix.Bits() == 0 && !scoped {
				return fmt.Errorf("unrestricted source in exemption %s", x.ID)
			}
			x.prefixes = append(x.prefixes, prefix)
		}
		if !scoped && len(x.prefixes) == 0 {
			return fmt.Errorf("missing scope in exemption %s", x.ID)
		}
		if x.ExpiresAt != "" {
			expiry, err := time.Parse(time.RFC3339, x.ExpiresAt)
			if err != nil {
				return fmt.Errorf("invalid expiry in exemption %s", x.ID)
			}
			x.expiry = expiry
		}
	}
	return nil
}

// MatchExemption applies the first matching rule in pack order. Only the
// opaque ID and a caller-owned detector list leave the ingress matcher.
func (s *Snapshot) MatchExemption(ip netip.Addr, method, requestPath, workload string, now time.Time) (string, []string) {
	var checkedPath, cleanPath bool
	for i := range s.behaviors.Exemptions {
		x := &s.behaviors.Exemptions[i]
		if x.ExpiresAt != "" && !now.Before(x.expiry) ||
			len(x.Methods) > 0 && !slices.Contains(x.Methods, method) ||
			len(x.WorkloadClasses) > 0 && !slices.Contains(x.WorkloadClasses, workload) ||
			len(x.prefixes) > 0 && !slices.ContainsFunc(x.prefixes, func(p netip.Prefix) bool { return p.Contains(ip) }) {
			continue
		}
		if len(x.Paths) > 0 && !checkedPath {
			cleanPath, checkedPath = validPath(requestPath), true
		}
		if len(x.Paths) > 0 && (!cleanPath || !slices.ContainsFunc(x.Paths, func(p string) bool {
			return p == requestPath || strings.HasSuffix(p, "/*") && strings.HasPrefix(requestPath, strings.TrimSuffix(p, "*"))
		})) {
			continue
		}
		return x.ID, slices.Clone(x.Detectors)
	}
	return "", nil
}

func validPath(s string) bool {
	if !strings.HasPrefix(s, "/") || len(s) > 1024 || strings.ContainsAny(s, "?#%\\") ||
		strings.IndexFunc(s, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
		return false
	}
	clean := path.Clean(s)
	return clean == s || clean != "/" && clean+"/" == s
}

func identifier(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_') {
			return false
		}
	}
	return true
}

func validateProfiles(profiles []fingerprint.Profile) error {
	if len(profiles) == 0 || len(profiles) > 256 {
		return errors.New("invalid profile count")
	}
	ids := map[string]bool{}
	for i := range profiles {
		p := &profiles[i]
		if !identifier(p.ID) || ids[p.ID] || p.Severity != "corroborating" {
			return fmt.Errorf("invalid or duplicate profile %q", p.ID)
		}
		ids[p.ID] = true
		if p.JA4C != "" {
			if len(p.JA4C) != 12 || p.JA4C == "000000000000" || strings.TrimSpace(p.Source) == "" ||
				p.Match != "" || p.Header != "" || p.Value != "" || p.Family != "" ||
				(p.Stack != "proxy" && p.Stack != "non_browser" && p.Stack != "browser") {
				return fmt.Errorf("invalid TLS profile %q", p.ID)
			}
			if _, err := hex.DecodeString(p.JA4C); err != nil {
				return fmt.Errorf("invalid JA4_c in %q: %w", p.ID, err)
			}
			p.JA4C = strings.ToLower(p.JA4C)
			continue
		}
		if p.Stack != "" || !identifier(p.Family) || strings.TrimSpace(p.Value) == "" || len(p.Value) > 128 ||
			(p.Match != "prefix" && p.Match != "exact" && p.Match != "substring") {
			return fmt.Errorf("invalid literal profile %q", p.ID)
		}
		p.Value = strings.ToLower(p.Value)
		p.Header = http.CanonicalHeaderKey(p.Header)
		switch p.Header {
		case "", "Sec-Ch-Ua", "Mcp-Client", "Mcp-Client-Name", "X-Mcp-Client", "X-Mcp-Client-Name", "Mcp-User-Agent", "X-Mcp-User-Agent":
		default:
			return fmt.Errorf("unsupported client hint in %q", p.ID)
		}
	}
	return nil
}

type Decoy struct {
	Path           string   `json:"path"`
	Methods        []string `json:"methods"`
	SimulatedWrite bool     `json:"simulated_write"`
	ContentType    string   `json:"content_type"`
	StatusCode     int      `json:"status_code"`
	TemplateKind   string   `json:"template_kind"`
}

func validateDecoys(routes []Decoy) error {
	if len(routes) == 0 || len(routes) > 1024 {
		return errors.New("invalid decoy count")
	}
	seen := map[string]bool{}
	for _, r := range routes {
		write, content, status := false, "application/json", 200
		switch r.TemplateKind {
		case "env", "git_config":
			content = "text/plain"
		case "admin_keys", "mcp_tools", "swagger":
		case "token_created", "user_created":
			write, status = true, 201
		default:
			return errors.New("unknown decoy template")
		}
		if !validPath(r.Path) || len(r.Methods) == 0 || r.SimulatedWrite != write || r.ContentType != content || r.StatusCode != status {
			return fmt.Errorf("invalid decoy %q", r.Path)
		}
		for _, m := range r.Methods {
			id := m + " " + r.Path
			if seen[id] || write && m != "POST" && m != "PUT" && m != "PATCH" || !write && m != "GET" && m != "HEAD" {
				return fmt.Errorf("invalid or duplicate decoy %q", id)
			}
			seen[id] = true
		}
	}
	return nil
}
