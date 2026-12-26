package rules

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"path"
	"strings"
	"time"
	"unicode"

	"github.com/0xauditx/trailglass/internal/fingerprint"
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
	PathSweep      PathSweep      `json:"d08_path_sweep"`
	MultiToolchain MultiToolchain `json:"d09_multi_toolchain"`
	ExfilBudget    ExfilBudget    `json:"d10_exfil_budget"`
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
	ChallengeRecords int `json:"challenge_records"`
	BlockRecords     int `json:"block_records"`
	ChallengePages   int `json:"challenge_pages"`
	BlockPages       int `json:"block_pages"`
}

type RouteOverride struct {
	PathPrefix string `json:"path_prefix"`
	Limits
}

type ExfilBudget struct {
	Window Window `json:"window"`
	Limits
	MaxInflightPerScope       int             `json:"max_inflight_per_scope"`
	GraphQLBlockIntrospection bool            `json:"graphql_block_introspection"`
	GraphQLMaxAliases         int             `json:"graphql_max_aliases"`
	SensitiveKeys             []string        `json:"sensitive_keys"`
	RouteOverrides            []RouteOverride `json:"route_overrides"`
}

func ordered(challenge, block, limit int) bool {
	return challenge > 0 && challenge < block && block <= limit
}

func (l Limits) valid() bool {
	return ordered(l.ChallengeRecords, l.BlockRecords, 1_000_000_000) && ordered(l.ChallengePages, l.BlockPages, 1_000_000)
}

func (b Behaviors) validate() error {
	p, m, e := b.PathSweep, b.MultiToolchain, b.ExfilBudget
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
	keys := map[string]bool{}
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
	return nil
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
