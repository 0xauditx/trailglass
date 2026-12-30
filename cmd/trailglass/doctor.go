package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/0xauditx/trailglass/internal/config"
	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/gateway"
	"github.com/0xauditx/trailglass/internal/live"
	"github.com/0xauditx/trailglass/internal/rules"
	"github.com/0xauditx/trailglass/internal/shield"
	"github.com/0xauditx/trailglass/internal/store"
)

const (
	pass = "PASS"
	warn = "WARN"
	fail = "FAIL"
)

type doctorCheck struct {
	Name    string `json:"name"`
	Status  string `json:"status"`
	Message string `json:"message"`
}

func doctorCommand(args []string) error {
	f := flags("doctor")
	target := f.String("target", "shield", "shield | authorize")
	path := f.String("runtime-config", "", "runtime JSON configuration")
	probe := f.Bool("probe-upstream", true, "check origin and active decoy paths with read-only requests")
	asJSON := f.Bool("json", false, "emit JSON checklist")
	if err := parse(f, args); err != nil {
		return err
	}
	if *target != "shield" && *target != "authorize" {
		return usageError("--target must be one of: shield, authorize")
	}
	if *path == "" {
		return usageError("--runtime-config is required (example: trailglass doctor --runtime-config ./tg-deploy/runtime.json)")
	}
	checks := preflightTarget(*path, *probe, *target)
	ok := true
	for _, c := range checks {
		if c.Status == fail {
			ok = false
		}
	}
	if *asJSON {
		if err := json.NewEncoder(os.Stdout).Encode(struct {
			OK     bool          `json:"ok"`
			Checks []doctorCheck `json:"checks"`
		}{ok, checks}); err != nil {
			return err
		}
	} else {
		for _, c := range checks {
			if _, err := fmt.Fprintf(os.Stdout, "%-4s  %-30s  %s\n", c.Status, c.Name, c.Message); err != nil {
				return err
			}
		}
	}
	if !ok {
		return assertion
	}
	return nil
}

func preflight(path string, probe bool) []doctorCheck {
	return preflightTarget(path, probe, "shield")
}

func preflightTarget(path string, probe bool, target string) []doctorCheck {
	data, err := readSmall(path, 1<<20)
	if err != nil {
		return []doctorCheck{{"runtime_config", fail, "cannot read runtime configuration"}}
	}
	defer clear(data)
	r, err := config.LoadRuntime(bytes.NewReader(data))
	if err != nil || !validRuntime(r) {
		checks := []doctorCheck{{"runtime_config", fail, "invalid runtime configuration"}}
		// LoadRuntime rejects invalid history settings before returning a config.
		raw := config.DefaultRuntime()
		if json.Unmarshal(data, &raw) == nil && !raw.ValidHistory() {
			checks = append(checks, checkBudgetHistory(raw, nil))
		}
		return checks
	}
	if target == "authorize" && r.Listen == "" {
		r.Listen = "127.0.0.1:8790"
	}
	edge, err := edgeConfig(r)
	if err != nil {
		return []doctorCheck{{"runtime_config", fail, "invalid trusted proxy CIDR"}}
	}
	pack, err := rules.Load(r.RulesDir)
	ruleCheck := doctorCheck{"rules", fail, "invalid rule packs"}
	if err == nil {
		ruleCheck = doctorCheck{"rules", pass, fmt.Sprintf("version %s, hash %.12s", pack.Version(), pack.Hash())}
		edge.Rules = pack
	}

	checks := []doctorCheck{checkRuntime(r, edge), ruleCheck, checkState(r), checkStore(r), checkTLS(r.TLSCert, r.TLSKey)}
	if target == "authorize" {
		checks = append(checks, gatewayChecks(r)...)
	} else {
		upstreamTLS := checkUpstreamTLS(r)
		checks = append(checks, upstreamTLS)
		if probe && r.Upstream != "" && pack != nil && checks[0].Status == pass && upstreamTLS.Status != fail {
			checks = append(checks, checkOrigin(r.Upstream, edge, edge.DecoyRoutes(pack, true)))
		}
	}
	posture := doctorCheck{"safety_posture", pass, "no deployment warnings"}
	var warnings []string
	if r.Mode == "enforce" && r.StoreURL == "" && r.StoreURLFile == "" && r.StateDir == "" {
		warnings = append(warnings, "enforce mode has no persistent store")
	}
	if r.NetworkRemediation && len(r.TrustedProxies) == 0 {
		warnings = append(warnings, "network remediation enabled without trusted proxies")
	}
	if len(warnings) > 0 {
		posture.Status, posture.Message = warn, strings.Join(warnings, ", ")
	}
	checks = append(checks, checkAuditLog(r.AuditLog), checkMetricsListener(r), checkStoreTLS(r), checkExemptions(pack))
	budget := checkBudgetPosture(r, pack)
	if target == "shield" {
		checks = append(checks, checkBudgetHistory(r, pack))
	} else {
		if r.BudgetHistoryDir != "" {
			checks = append(checks, doctorCheck{"budget_history", fail, "authorize does not support budget history"})
		}
		if mode, _ := resolveObservationMode(r); mode == "request-only" {
			budget.Message += " Request-only checks page size without leases, in-flight limits or response accounting."
		}
	}
	return append(checks, budget, posture)
}

func gatewayChecks(r config.RuntimeConfig) []doctorCheck {
	auth := doctorCheck{"gateway_auth", pass, "loopback authorization without a token"}
	token, err := gatewayToken(r)
	if err != nil {
		auth.Status, auth.Message = fail, err.Error()
	} else if len(token) > 0 {
		clear(token)
		auth.Message = "gateway bearer token configured"
	}
	adapter := doctorCheck{"gateway_adapter", pass, "envoy"}
	if r.Adapter != "" {
		adapter.Message = r.Adapter
	}
	if !gateway.ValidAdapter(r.Adapter) {
		adapter.Status, adapter.Message = fail, "adapter must be envoy, nginx or traefik"
	}
	mode, err := resolveObservationMode(r)
	observation := doctorCheck{"gateway_observation", pass, mode}
	affinity := doctorCheck{"gateway_affinity", pass, "request-only does not require callbacks"}
	if err != nil {
		observation.Status, observation.Message = fail, err.Error()
		affinity.Status, affinity.Message = fail, "resolve observation mode first"
	} else if mode == "observed" {
		affinity.Status, affinity.Message = warn, "Route /v1/observe to the same authorize instance. Shared storage cannot correlate callbacks. Verify routing externally."
	}
	return []doctorCheck{auth, adapter, observation, affinity}
}

func checkBudgetHistory(r config.RuntimeConfig, pack *rules.Snapshot) doctorCheck {
	const name = "budget_history"
	if !r.ValidHistory() {
		return doctorCheck{name, fail, "invalid budget_history_dir or budget_history_max_bytes (64 MiB to 1 TiB)"}
	}
	if r.BudgetHistoryDir == "" {
		return doctorCheck{name, pass, "budget history disabled"}
	}
	if !validRouteTemplates(r.RouteTemplates) {
		return doctorCheck{name, fail, "invalid route_templates for budget history"}
	}
	dir := filepath.Clean(r.BudgetHistoryDir)
	info, err := os.Lstat(dir)
	message := "private writable budget history directory (0700)"
	if errors.Is(err, os.ErrNotExist) {
		dir = filepath.Dir(dir)
		info, err = os.Stat(dir)
		if err != nil || !info.IsDir() || info.Mode().Perm()&0222 == 0 {
			return doctorCheck{name, fail, "budget history parent must be an existing writable directory"}
		}
		message = "writable parent for a new private budget history directory"
	} else if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		return doctorCheck{name, fail, "budget history requires a non-symlink directory with mode 0700"}
	}
	tmp, err := os.CreateTemp(dir, ".doctor-*")
	if err != nil || errors.Join(tmp.Close(), os.Remove(tmp.Name())) != nil {
		return doctorCheck{name, fail, "cannot create and remove a file in the budget history directory or parent"}
	}
	if len(r.RouteTemplates) == 0 && pack != nil && len(pack.Behaviors().ExfilBudget.RouteOverrides) == 0 {
		return doctorCheck{name, warn, "set explicit route_templates before capture to review learned overrides without unresolved_route_override"}
	}
	return doctorCheck{name, pass, message}
}

func checkBudgetPosture(r config.RuntimeConfig, pack *rules.Snapshot) doctorCheck {
	const name = "budget_posture"
	if pack == nil {
		return doctorCheck{name, fail, "cannot check export budgets until rule packs are valid"}
	}
	b := pack.Behaviors().ExfilBudget
	var chain []string
	if r.SessionCookie != "" || r.SessionHeader != "" && len(r.TrustedProxies) > 0 {
		chain = append(chain, "session")
	}
	if len(r.CredentialHeaders) > 0 {
		chain = append(chain, "credential")
	}
	chain = append(chain, "fingerprint_net")
	message := fmt.Sprintf("block_scope=%s api_warning=%s identity=%s", b.BlockScope, b.APIWarning, strings.Join(chain, " → "))
	switch {
	case r.SessionCookie == "" && len(r.CredentialHeaders) == 0:
		return doctorCheck{name, warn, message + " — clients behind shared NAT may share a budget. Configure credential_headers or session_cookie."}
	case r.Mode == "enforce" && b.BlockScope == "identity" && b.APIWarning == "pow" && len(r.CredentialHeaders) > 0 && r.SessionCookie == "":
		return doctorCheck{name, warn, message + " — credential-only API clients may face proof-of-work challenges and cross-route blocks. Consider --preset api."}
	}
	return doctorCheck{name, pass, message}
}

func checkAuditLog(path string) doctorCheck {
	const name = "audit_log"
	switch path {
	case "":
		return doctorCheck{name, pass, "decision audit log not configured"}
	case "-":
		return doctorCheck{name, pass, "streaming decision audit log to stdout"}
	}
	info, err := os.Lstat(path)
	if err == nil {
		if info.Mode() != 0600 {
			return doctorCheck{name, fail, "decision audit log must be a regular non-symlink file with mode 0600"}
		}
		return doctorCheck{name, pass, "private decision audit log with mode 0600"}
	}
	if !errors.Is(err, os.ErrNotExist) || os.IsPathSeparator(path[len(path)-1]) {
		return doctorCheck{name, fail, "cannot inspect decision audit log file path"}
	}
	// Probe the directory without creating or truncating the configured log.
	parent := filepath.Dir(path)
	dir, err := os.Lstat(parent)
	if err != nil || !dir.IsDir() || dir.Mode().Perm()&0222 == 0 {
		return doctorCheck{name, fail, "audit log parent must be an existing writable directory"}
	}
	tmp, err := os.CreateTemp(parent, ".doctor-*")
	if err != nil || errors.Join(tmp.Close(), os.Remove(tmp.Name())) != nil {
		return doctorCheck{name, fail, "cannot create and remove a file in audit log directory"}
	}
	return doctorCheck{name, pass, "decision audit log directory is writable"}
}

func checkMetricsListener(r config.RuntimeConfig) doctorCheck {
	const name = "metrics_listener"
	switch {
	case r.MetricsListen == "":
		return doctorCheck{name, pass, "dedicated metrics listener not configured"}
	case !validListener(r.MetricsListen):
		return doctorCheck{name, fail, "metrics_listen must be host:port with port 1-65535"}
	case r.MetricsListen == r.Listen:
		return doctorCheck{name, fail, "metrics_listen conflicts with listen"}
	case r.MetricsListen == r.ConsoleListen:
		return doctorCheck{name, fail, "metrics_listen conflicts with console_listen"}
	}
	return doctorCheck{name, pass, "dedicated metrics listener address is valid"}
}

func checkStoreTLS(r config.RuntimeConfig) doctorCheck {
	return checkClientTLS("store", r.StoreCAFile, r.StoreTLSCert, r.StoreTLSKey)
}

func checkUpstreamTLS(r config.RuntimeConfig) doctorCheck {
	return checkClientTLS("upstream", r.UpstreamCAFile, r.UpstreamTLSCert, r.UpstreamTLSKey)
}

func checkClientTLS(target, ca, cert, key string) doctorCheck {
	name := target + "_tls_pair"
	if ca != "" {
		data, err := readSmall(ca, 1<<20)
		if err != nil {
			return doctorCheck{name, fail, "cannot read " + target + " CA file (maximum 1 MiB)"}
		}
		if !x509.NewCertPool().AppendCertsFromPEM(data) {
			return doctorCheck{name, fail, target + " CA file must contain at least one PEM-encoded X.509 certificate"}
		}
	}
	if cert == "" && key == "" {
		if ca != "" {
			return doctorCheck{name, pass, "valid " + target + " CA file, no client certificate configured"}
		}
		return doctorCheck{name, pass, target + " TLS files not configured"}
	}
	check := checkTLS(cert, key)
	return doctorCheck{name, check.Status, target + " mTLS client — " + check.Message}
}

func checkExemptions(pack *rules.Snapshot) doctorCheck {
	const name = "exemptions_posture"
	if pack == nil {
		return doctorCheck{name, fail, "cannot check declarative exemptions until rule packs are valid"}
	}
	entries := pack.Behaviors().Exemptions
	if len(entries) == 0 {
		return doctorCheck{name, pass, "no declarative exemptions configured"}
	}
	now := time.Now()
	expired, soon := 0, 0
	for _, entry := range entries {
		if entry.ExpiresAt == "" {
			continue
		}
		expiry, err := time.Parse(time.RFC3339, entry.ExpiresAt)
		if err != nil {
			return doctorCheck{name, fail, "invalid declarative exemption expiry"}
		}
		if !expiry.After(now) {
			expired++
		} else if expiry.Sub(now) <= 7*24*time.Hour {
			soon++
		}
	}
	var warnings []string
	if expired > 0 {
		warnings = append(warnings, fmt.Sprintf("%d expired", expired))
	}
	if soon > 0 {
		warnings = append(warnings, fmt.Sprintf("%d expiring soon (within 7 days)", soon))
	}
	if len(warnings) > 0 {
		return doctorCheck{name, warn, "review declarative exemptions — " + strings.Join(warnings, ", ")}
	}
	return doctorCheck{name, pass, fmt.Sprintf("declarative exemptions (%d active)", len(entries))}
}

func checkRuntime(r config.RuntimeConfig, edge shield.Config) doctorCheck {
	const name = "runtime_config"
	engine, err := loadConfig(r.EngineConfig)
	if err != nil {
		return doctorCheck{name, fail, "invalid engine configuration"}
	}
	if edge.Rules != nil {
		c, err := live.New(live.Options{Engine: engine, Rules: edge.Rules, Mode: enforce.Mode(r.Mode)})
		if err != nil {
			return doctorCheck{name, fail, "invalid live engine settings"}
		}
		_, err = shield.NewEdge(edge, c)
		c.Close()
		if err != nil {
			return doctorCheck{name, fail, "invalid identity or decoy configuration"}
		}
	}
	if r.RemediateConfig != "" {
		// Never enable the journal or apply adapters during a dry check.
		d, err := openRemediation(r.RemediateConfig, "", false, edge.IPResolver)
		if err != nil || d.Close() != nil {
			return doctorCheck{name, fail, "invalid remediation configuration"}
		}
	}
	return doctorCheck{name, pass, "runtime and optional configurations valid"}
}

func checkState(r config.RuntimeConfig) doctorCheck {
	const name = "state_and_keys"
	if r.StateDir == "" {
		status := pass
		if r.Mode == "enforce" {
			status = warn
		}
		return doctorCheck{name, status, "ephemeral keys, no state directory"}
	}
	dir, err := os.Lstat(r.StateDir)
	if err != nil || !dir.IsDir() || dir.Mode().Perm() != 0700 {
		return doctorCheck{name, fail, "state directory must exist with mode 0700"}
	}
	keyPath := filepath.Join(r.StateDir, "keys.json")
	info, err := os.Lstat(keyPath)
	if err != nil || info.Mode() != 0600 {
		return doctorCheck{name, fail, "keys.json must be a regular non-symlink file with mode 0600"}
	}
	if _, err = store.LoadOrCreateKeys(keyPath); err != nil {
		return doctorCheck{name, fail, "invalid keys.json"}
	}
	tmp, err := os.CreateTemp(r.StateDir, ".doctor-*")
	if err != nil || errors.Join(tmp.Close(), os.Remove(tmp.Name())) != nil {
		return doctorCheck{name, fail, "cannot create and remove a file in state directory"}
	}
	return doctorCheck{name, pass, "private writable directory and valid keys"}
}

func checkStore(r config.RuntimeConfig) doctorCheck {
	const name = "store_connectivity"
	raw, err := readStoreURL(r)
	if err != nil {
		return doctorCheck{name, fail, "cannot read Redis URL file"}
	}
	if raw == "" {
		return doctorCheck{name, pass, "external store not configured"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	// Probe with the same trust roots and client identity as the runtime.
	db, err := store.OpenRedisWithOptions(ctx, raw, redisOptions(r, 3*time.Second))
	if err != nil {
		return doctorCheck{name, fail, "Redis/Valkey connection or PING failed"}
	}
	if err = db.Close(); err != nil {
		return doctorCheck{name, fail, "store close failed"}
	}
	return doctorCheck{name, pass, "Redis/Valkey PING succeeded"}
}

func checkTLS(cert, key string) doctorCheck {
	const name = "tls_pair"
	if cert == "" && key == "" {
		return doctorCheck{name, pass, "TLS not configured"}
	}
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		return doctorCheck{name, fail, "cannot load matching certificate and private key"}
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return doctorCheck{name, fail, "invalid leaf certificate"}
	}
	now := time.Now()
	switch {
	case now.Before(leaf.NotBefore):
		return doctorCheck{name, fail, "certificate not yet valid"}
	case !now.Before(leaf.NotAfter):
		return doctorCheck{name, fail, "certificate expired"}
	case leaf.NotAfter.Sub(now) < 14*24*time.Hour:
		return doctorCheck{name, warn, "certificate expires in under 14 days"}
	}
	return doctorCheck{name, pass, "matching TLS pair and current certificate"}
}

func checkOrigin(raw string, edge shield.Config, routes []enforce.DecoyRoute) doctorCheck {
	const name = "upstream_and_decoy_collisions"
	origin, err := url.Parse(raw)
	if err != nil {
		return doctorCheck{name, fail, "invalid upstream"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	tc, err := edge.UpstreamTLSConfig()
	if err != nil {
		return doctorCheck{name, fail, "cannot load upstream TLS configuration"}
	}
	client := directClient()
	client.Transport.(*http.Transport).TLSClientConfig = tc
	defer client.CloseIdleConnections()
	probe := func(method string, target *url.URL) (int, error) {
		req, err := http.NewRequestWithContext(ctx, method, target.String(), nil)
		if err != nil {
			return 0, err
		}
		resp, err := client.Do(req)
		if err != nil {
			return 0, err
		}
		return resp.StatusCode, resp.Body.Close()
	}
	if code, err := probe(http.MethodHead, origin); err != nil || code >= 500 {
		return doctorCheck{name, fail, "upstream unreachable or returned a server error"}
	}
	seen := make(map[string]bool)
	var collision string
	inconclusive := false
	for _, r := range routes {
		method := http.MethodHead
		if r.SimulatedWrite {
			method = http.MethodOptions
		}
		key := method + " " + r.Path
		if seen[key] {
			continue
		}
		seen[key] = true
		// Match ReverseProxy's base-path and query joining exactly.
		p := httputil.ProxyRequest{Out: &http.Request{URL: &url.URL{Path: r.Path}}}
		p.SetURL(origin)
		code, err := probe(method, p.Out.URL)
		if err != nil || code >= 500 {
			inconclusive = true
			if ctx.Err() != nil {
				break
			}
			continue
		}
		switch code {
		case 200, 201, 204, 301, 302, 307, 308:
			if collision == "" {
				collision = fmt.Sprintf("decoy route collides with live upstream route %q (HTTP %d)", r.Path, code)
			}
		case 404, 405, 401, 403:
		default:
			inconclusive = true
		}
	}
	if collision != "" {
		return doctorCheck{name, fail, collision}
	}
	if inconclusive {
		return doctorCheck{name, fail, "could not verify every decoy route"}
	}
	return doctorCheck{name, pass, fmt.Sprintf("origin reachable, %d decoy probes clear", len(seen))}
}
