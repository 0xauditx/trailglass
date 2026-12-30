package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/0xauditx/trailglass/internal/auditlog"
	"github.com/0xauditx/trailglass/internal/config"
	"github.com/0xauditx/trailglass/internal/console"
	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/gateway"
	"github.com/0xauditx/trailglass/internal/history"
	"github.com/0xauditx/trailglass/internal/live"
	"github.com/0xauditx/trailglass/internal/remediate"
	"github.com/0xauditx/trailglass/internal/rules"
	"github.com/0xauditx/trailglass/internal/shield"
	"github.com/0xauditx/trailglass/internal/store"
)

func shieldOnlyFlag(name string) bool {
	switch name {
	case "preset", "max-records", "window", "mcp-error-format", "budget-history-dir", "budget-history-max-bytes", "console-listen", "operator-token-file", "upstream",
		"upstream-ca-file", "upstream-tls-cert", "upstream-tls-key", "normalize-accept-encoding", "preserve-host":
		return true
	}
	return false
}

const invalidMode = usageError("--mode must be one of: shadow, challenge, enforce")

func runtimeFlags(command string, args []string) (config.RuntimeConfig, string, error) {
	f := flags(command)
	r := config.DefaultRuntime()
	listen := "127.0.0.1:8790"
	var preset, window, maxRecords string
	if command == "shield" {
		f.StringVar(&preset, "preset", "", "api: credential identity, per-route limits and warning-only soft thresholds")
		f.StringVar(&maxRecords, "max-records", "", "default record limit (1..1000000000), implies --preset api without --runtime-config")
		f.StringVar(&window, "window", "", "export budget window (1s..24h)")
		f.StringVar(&r.MCPErrorFormat, "mcp-error-format", "", "MCP denials: http (default) or jsonrpc")
		listen = "127.0.0.1:8080"
		f.StringVar(&r.BudgetHistoryDir, "budget-history-dir", "", "private directory for opt-in D10 history")
		f.Int64Var(&r.BudgetHistoryMaxBytes, "budget-history-max-bytes", r.BudgetHistoryMaxBytes, "history retention in bytes (64 MiB to 1 TiB)")
		f.BoolVar(&r.NormalizeAcceptEncoding, "normalize-accept-encoding", r.NormalizeAcceptEncoding, "negotiate inspectable gzip or identity responses")
		f.StringVar(&r.Upstream, "upstream", "", "HTTP(S) origin")
		f.StringVar(&r.UpstreamCAFile, "upstream-ca-file", "", "PEM root CA bundle for the HTTPS origin")
		f.StringVar(&r.UpstreamTLSCert, "upstream-tls-cert", "", "HTTPS origin client certificate file")
		f.StringVar(&r.UpstreamTLSKey, "upstream-tls-key", "", "HTTPS origin client private key file")
		f.BoolVar(&r.PreserveHost, "preserve-host", false, "forward the incoming Host to the origin")
		f.StringVar(&r.ConsoleListen, "console-listen", "", "optional loopback war-room listener (127.0.0.1:8787)")
		f.StringVar(&r.OperatorTokenFile, "operator-token-file", "", "protected console token file")
	} else {
		f.StringVar(&r.ObservationMode, "observation-mode", "", "request-only | observed")
		f.StringVar(&r.Adapter, "adapter", r.Adapter, "envoy | nginx | traefik")
		f.StringVar(&r.TokenFile, "token-file", "", "Bearer token for observation and off-loopback authorization")
	}
	file := f.String("runtime-config", "", "runtime JSON configuration")
	networkKey := f.String("network-key-file", "", "optional stable network HMAC key")
	f.StringVar(&r.Listen, "listen", listen, "HTTP listener")
	f.IntVar(&r.DrainDelaySeconds, "drain-delay", r.DrainDelaySeconds, "seconds to serve after readiness fails (0..300)")
	f.IntVar(&r.ShutdownTimeoutSeconds, "shutdown-timeout", r.ShutdownTimeoutSeconds, "graceful shutdown timeout in seconds (1..300)")
	f.StringVar(&r.MetricsListen, "metrics-listen", "", "optional read-only HTTP listener for /metrics, /healthz and /readyz")
	f.StringVar(&r.TLSCert, "tls-cert", "", "TLS certificate file")
	f.StringVar(&r.TLSKey, "tls-key", "", "TLS private key file")
	f.BoolVar(&r.FailOpen, "fail-open", r.FailOpen, "allow on coordinator overload except verified restrictions")
	f.StringVar(&r.Tenant, "tenant", r.Tenant, "tenant reference")
	f.StringVar(&r.RemediateConfig, "remediate-config", "", "optional adapter configuration (dry run by default)")
	f.BoolVar(&r.EnableApply, "enable-apply", false, "enable live remediation writes")
	f.StringVar(&r.Mode, "mode", r.Mode, "shadow | challenge | enforce")
	f.StringVar(&r.EngineConfig, "config", "", "engine configuration")
	f.StringVar(&r.StateDir, "state-dir", "", "private directory for keys and local state")
	f.StringVar(&r.StoreURL, "store-url", "", "Redis state URL")
	f.StringVar(&r.StoreURLFile, "store-url-file", "", "file containing the Redis state URL")
	f.IntVar(&r.StorePoolSize, "store-pool-size", 0, "Redis connection limit (1..128, 0 selects 8)")
	f.StringVar(&r.StoreCAFile, "store-ca-file", "", "PEM root CA file for rediss")
	f.StringVar(&r.StoreTLSCert, "store-tls-cert", "", "client certificate file for rediss")
	f.StringVar(&r.StoreTLSKey, "store-tls-key", "", "client private key file for rediss")
	f.StringVar(&r.AuditLog, "audit-log", "", "decision JSONL file or - for stdout")
	f.StringVar(&r.RulesDir, "rules-dir", "", "rule pack override directory")
	f.BoolVar(&r.EnableSimulatedWrites, "enable-simulated-writes", false, "isolate simulated writes in every mode")
	f.BoolVar(&r.NetworkRemediation, "network-remediation", false, "escalate high-confidence anonymous blocks to network remediation")
	list := func(dst *[]string) func(string) error {
		return func(value string) error {
			*dst = []string{}
			if value != "" {
				*dst = strings.Split(value, ",")
			}
			return nil
		}
	}
	f.Func("trusted-proxies", "comma-separated trusted gateway CIDRs", list(&r.TrustedProxies))
	f.Func("credential-headers", "ordered credential headers or default (Authorization,X-API-Key)", func(value string) error {
		names := strings.Split(value, ",")
		for i := range names {
			names[i] = strings.Trim(names[i], " \t")
		}
		var err error
		r.CredentialHeaders, err = config.NormalizeCredentialHeaders(names)
		return err
	})
	f.Func("decoy-paths", "comma-separated opt-in routes or default", list(&r.DecoyPaths))
	f.Func("graphql-paths", "comma-separated exact GraphQL paths", list(&r.GraphQLPaths))
	f.Func("mcp-paths", "comma-separated exact MCP paths", list(&r.MCPPaths))
	f.Func("route-templates", "comma-separated templates with {id} placeholders", list(&r.RouteTemplates))
	f.StringVar(&r.SessionCookie, "session-cookie", "", "session cookie to pseudonymize")
	f.StringVar(&r.SessionHeader, "session-header", "", "trusted session reference header")
	f.StringVar(&r.ActorHeader, "actor-header", "", "trusted actor reference header")
	f.StringVar(&r.WorkloadHeader, "workload-header", "", "trusted workload class header")
	f.IntVar(&r.PoWDifficulty, "pow-difficulty", r.PoWDifficulty, "proof-of-work bits (12..22)")
	if err := parse(f, args); err != nil {
		return r, "", err
	}
	set := explicitFlags(f)
	if set["preset"] && preset != "api" {
		return r, "", usageError("--preset must be api")
	}
	if set["preset"] && set["runtime-config"] {
		return r, "", usageError("--preset cannot be combined with --runtime-config")
	}
	if set["runtime-config"] && *file == "" && set["max-records"] {
		return r, "", usageError("--runtime-config requires a file")
	}
	if *file != "" {
		data, err := readSmall(*file, 1<<20)
		if err != nil {
			return r, "", err
		}
		defer clear(data)
		r, err = config.LoadRuntime(bytes.NewReader(data))
		if err != nil {
			return r, "", invalid
		}
		if r.Listen == "" {
			r.Listen = listen
		}
		// All bindings point to fields of r. Reapply only flags present on the
		// command line, including explicit false, zero and empty values.
		if err = parse(f, args); err != nil {
			return r, "", err
		}
	}
	if set["mcp-error-format"] && (r.MCPErrorFormat == "" || !r.ValidMCPErrorFormat()) {
		return r, "", invalidMCPFormat
	}
	if set["max-records"] {
		n, err := strconv.Atoi(maxRecords)
		if err != nil || n < 1 || n > 1_000_000_000 {
			return r, "", usageError("--max-records must be an integer from 1 to 1000000000")
		}
		r.MaxRecords = n
	}
	if set["window"] {
		var duration rules.Window
		if duration.UnmarshalText([]byte(window)) != nil {
			return r, "", usageError("--window must be a duration between 1s and 24h")
		}
		r.BudgetWindow = time.Duration(duration)
	}
	r.APIPreset = preset == "api" || r.MaxRecords > 0 && *file == ""
	if r.APIPreset {
		apiIdentityDefaults(&r, set)
	}
	if !enforce.Mode(r.Mode).Valid() {
		return r, "", invalidMode
	}
	if !r.ValidStoreSource() || !r.ValidUpstreamTLS() || !r.ValidShutdown() || !r.ValidHistory() || command != "shield" && r.BudgetHistoryDir != "" {
		return r, "", invalid
	}
	if command == "authorize" {
		mode, err := resolveObservationMode(r)
		if err != nil {
			return r, "", fmt.Errorf("%w: %v", invalid, err)
		}
		r.ObservationMode = mode
		if !gateway.ValidAdapter(r.Adapter) {
			return r, "", fmt.Errorf("%w: invalid gateway adapter", invalid)
		}
		if err := gateway.ValidateBind(r.Listen, r.TokenFile != ""); err != nil {
			return r, "", fmt.Errorf("%w: %v", invalid, err)
		}
	}
	return r, *networkKey, nil
}

func resolveObservationMode(r config.RuntimeConfig) (string, error) {
	switch r.ObservationMode {
	case "":
		if r.TokenFile != "" {
			return "", errors.New("token_file requires an explicit observation_mode: set --observation-mode request-only for Nginx/Traefik without /v1/observe or --observation-mode observed for Envoy Lua / Go middleware posting /v1/observe")
		}
		return "request-only", nil
	case "observed":
		if r.TokenFile == "" {
			return "", errors.New("observed mode requires token_file (--token-file)")
		}
	case "request-only":
	default:
		return "", errors.New("observation_mode must be request-only or observed")
	}
	return r.ObservationMode, nil
}

func gatewayToken(r config.RuntimeConfig) ([]byte, error) {
	if err := gateway.ValidateBind(r.Listen, r.TokenFile != ""); err != nil {
		return nil, err
	}
	if r.TokenFile == "" {
		return nil, nil
	}
	if r.TokenFile == "-" {
		return nil, errors.New("token_file must name a file")
	}
	b, err := readSmall(r.TokenFile, 4096)
	if err != nil {
		return nil, errors.New("cannot read gateway token_file (maximum 4096 bytes)")
	}
	token := bytes.TrimSpace(b)
	if len(token) == 0 || bytes.IndexFunc(token, func(r rune) bool { return r < 33 || r > 126 }) >= 0 {
		clear(b)
		return nil, errors.New("invalid gateway token_file: expected a non-empty printable ASCII token without spaces")
	}
	return token, nil
}

type realtimeStore interface {
	store.RestrictionStore
	store.NonceStore
	store.BudgetStore
}

func readStoreURL(r config.RuntimeConfig) (string, error) {
	if !r.ValidStoreSource() {
		return "", invalid
	}
	if r.StoreURLFile == "" {
		return r.StoreURL, nil
	}
	raw, err := readSmall(r.StoreURLFile, 4096)
	if err != nil {
		return "", err
	}
	defer clear(raw)
	url := bytes.TrimSpace(raw)
	if len(url) == 0 {
		return "", invalid
	}
	return string(url), nil
}

func redisOptions(r config.RuntimeConfig, timeout time.Duration) store.RedisOptions {
	return store.RedisOptions{
		Timeout: timeout, PoolSize: r.StorePoolSize, CAFile: r.StoreCAFile,
		TLSCertFile: r.StoreTLSCert, TLSKeyFile: r.StoreTLSKey,
	}
}

func openRealtimeStore(ctx context.Context, r config.RuntimeConfig) (realtimeStore, string, error) {
	url, err := readStoreURL(r)
	if err != nil {
		return nil, "", err
	}
	if url != "" {
		db, err := store.OpenRedisWithOptions(ctx, url, redisOptions(r, 0))
		if err != nil {
			return nil, "", errors.New("Redis unavailable or invalid configuration")
		}
		return db, "redis", nil
	}
	if r.StateDir != "" {
		db, err := store.OpenFile(r.StateDir, 65536)
		return db, "file", err
	}
	return store.NewMemory(65536), "memory", nil
}

func edgeConfig(r config.RuntimeConfig) (shield.Config, error) {
	cfg := shield.Config{
		UpstreamCAFile: r.UpstreamCAFile, UpstreamTLSCert: r.UpstreamTLSCert, UpstreamTLSKey: r.UpstreamTLSKey, PreserveHost: r.PreserveHost,
		DisableAcceptEncodingNormalization: !r.NormalizeAcceptEncoding,
		Tenant:                             r.Tenant, SessionCookie: r.SessionCookie, SessionHeader: r.SessionHeader,
		CredentialHeaders: r.CredentialHeaders, ActorHeader: r.ActorHeader, WorkloadHeader: r.WorkloadHeader, Templates: r.RouteTemplates,
		GraphQLPaths: r.GraphQLPaths, MCPPaths: r.MCPPaths, MCPErrorFormat: r.MCPErrorFormat,
		DecoyPaths: r.DecoyPaths, Difficulty: r.PoWDifficulty, EnableSimulatedWrites: r.EnableSimulatedWrites,
		IPResolver: remediate.NewIPResolver(65536),
	}
	for _, raw := range r.TrustedProxies {
		prefix, err := netip.ParsePrefix(raw)
		if err != nil {
			return shield.Config{}, invalid
		}
		cfg.TrustedProxies = append(cfg.TrustedProxies, prefix)
	}
	if len(r.DecoyPaths) == 1 && r.DecoyPaths[0] == "default" {
		cfg.DecoyPaths = enforce.DefaultDecoyPaths
	}
	// Preserve v1 read-decoy opt-in when no custom pack was configured.
	if r.RulesDir == "" && cfg.DecoyPaths == nil {
		cfg.DecoyPaths = []string{}
	}
	return cfg, nil
}

func realtime(command string, args []string) (err error) {
	r, networkKey, err := runtimeFlags(command, args)
	if err != nil {
		return err
	}
	if (r.TLSCert == "") != (r.TLSKey == "") || r.Listen == "" || networkKey == "-" || r.TokenFile == "-" || r.EnableApply && r.RemediateConfig == "" || r.OperatorTokenFile != "" && (r.ConsoleListen == "" || r.OperatorTokenFile == "-") {
		return invalid
	}
	var token []byte
	if command == "authorize" {
		token, err = gatewayToken(r)
		if err != nil {
			return err
		}
		defer clear(token)
	}
	cfg, err := edgeConfig(r)
	if err != nil {
		return err
	}
	engineConfig, err := loadConfig(r.EngineConfig)
	if err != nil {
		return err
	}
	loadRules := func() (*rules.Snapshot, error) {
		s, err := rules.Load(r.RulesDir)
		if err != nil {
			return nil, err
		}
		return s.WithBudgetDefaults(r.APIPreset, r.MaxRecords, rules.Window(r.BudgetWindow)), nil
	}
	snap, err := loadRules()
	if err != nil {
		return invalid
	}
	cfg.Rules = snap
	if networkKey != "" {
		cfg.NetworkKey, err = readSmall(networkKey, 4096)
		if err != nil {
			return err
		}
		defer clear(cfg.NetworkKey)
		if len(cfg.NetworkKey) < 32 {
			return invalid
		}
	}
	if r.StateDir != "" {
		keys, err := store.LoadOrCreateKeys(filepath.Join(r.StateDir, "keys.json"))
		if err != nil {
			return err
		}
		cfg.Keys = &keys
	}
	start, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	db, backend, err := openRealtimeStore(start, r)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, db.Close()) }()
	synced, err := store.NewSyncedBlocks(start, db, 0)
	if err != nil {
		return errors.New("cannot initialize restrictions")
	}
	cancel()
	defer func() { err = errors.Join(err, synced.Close()) }()
	cfg.Nonces = db
	opts := live.Options{
		RequestOnly: command == "authorize" && r.ObservationMode == "request-only",
		Engine:      engineConfig, Mode: enforce.Mode(r.Mode), FailOpen: r.FailOpen,
		Rules: snap, SyncedBlocks: synced, Budgets: db, StoreBackend: backend,
		NetworkRemediation: r.NetworkRemediation,
	}
	if r.BudgetHistoryDir != "" {
		opts.History, err = history.Open(history.Options{Dir: r.BudgetHistoryDir, MaxBytes: r.BudgetHistoryMaxBytes, Templates: r.RouteTemplates,
			Rules: snap, Mode: opts.Mode, RouteCapacity: live.RouteCapacity(engineConfig), PlanTTL: engineConfig.PlanTTL.Std()})
		if errors.Is(err, history.ErrInvalid) {
			return invalid
		}
		if err != nil {
			return err
		}
		defer func() { err = errors.Join(err, opts.History.Close()) }()
	}
	var audit *auditlog.Logger
	if r.AuditLog != "" {
		audit, err = auditlog.Open(r.AuditLog)
		if err != nil {
			return err
		}
		defer func() { err = errors.Join(err, audit.Close()) }()
		opts.AuditLog = audit
	}
	var dispatcher *remediate.Dispatcher
	if r.RemediateConfig != "" {
		dispatcher, err = openRemediation(r.RemediateConfig, "", r.EnableApply, cfg.IPResolver)
		if err != nil {
			return err
		}
		defer func() { err = errors.Join(err, dispatcher.Close()) }()
		opts.OnAction = dispatcher.OnAction
	}
	c, err := live.New(opts)
	if err != nil {
		return invalid
	}
	defer c.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// Both probes see cancellation immediately, even during a SIGHUP reload.
	ready := func() bool { return ctx.Err() == nil }
	var publish func(*rules.Snapshot) bool
	var startup func(string, string) error
	var mainServer, review, metrics *http.Server
	if r.MetricsListen != "" {
		var dropped func() uint64
		if dispatcher != nil {
			dropped = dispatcher.Dropped
		}
		metrics, err = console.MetricsServer(r.MetricsListen, c, dropped, ready)
		if err != nil {
			return invalid
		}
	}
	if command == "shield" {
		proxy, err := shield.New(r.Upstream, cfg, c)
		if err != nil {
			return invalid
		}
		defer proxy.Close()
		publish = proxy.SetRules
		startup = func(proxyAddr, consoleAddr string) error {
			return formatShieldStartup(os.Stderr, version, r, snap.DetectorRules().ExfilBudget, proxyAddr, consoleAddr)
		}
		mainServer = shield.Server(r.Listen, proxy)
		if r.ConsoleListen != "" {
			options := console.LiveOptions{Tenant: cfg.Tenant, Ready: ready}
			if dispatcher != nil {
				options.Remediation = dispatcher
			}
			if r.OperatorTokenFile != "" {
				b, err := readSmall(r.OperatorTokenFile, 4096)
				if err != nil {
					return err
				}
				defer clear(b)
				options.Token = bytes.TrimSpace(b)
				if len(options.Token) == 0 {
					return invalid
				}
			}
			ui, err := console.NewLive(r.ConsoleListen, c, options)
			if err != nil {
				return invalid
			}
			defer ui.Close()
			review = ui.HTTP
		}
	} else {
		server, err := gateway.New(r.Listen, r.Adapter, token, cfg, c)
		if err != nil {
			return invalid
		}
		defer server.Close()
		appendMetrics(metrics, server.WriteMetrics)
		publish = server.SetRules
		mainServer = server.HTTP
	}
	if opts.History != nil {
		addHistoryMetrics(metrics, opts.History)
		addHistoryMetrics(review, opts.History)
	}
	return serveRealtime(ctx, mainServer, review, metrics, r, startup, func() {
		if audit != nil && audit.Reopen() != nil {
			fmt.Fprintln(os.Stderr, "trailglass: audit log reopen failed")
		}
		next, err := loadRules()
		if err != nil || !publish(next) || !c.SetRules(next) {
			fmt.Fprintln(os.Stderr, "trailglass: rule reload rejected, previous rules retained")
		}
	})
}

// Append only to Prometheus responses on the two Shield listeners.
// Keep the console's access checks, status codes and all other paths intact.
func addHistoryMetrics(server *http.Server, h *history.Writer) {
	appendMetrics(server, func(w io.Writer) {
		fmt.Fprintf(w, "# TYPE trailglass_live_budget_history_drops_total counter\ntrailglass_live_budget_history_drops_total %d\n", h.Dropped())
	})
}

func appendMetrics(server *http.Server, write func(io.Writer)) {
	if server == nil {
		return
	}
	next := server.Handler
	server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r)
		if r.URL.Path == "/metrics" && r.Method == http.MethodGet && strings.Contains(w.Header().Get("Content-Type"), "version=0.0.4") {
			write(w)
		}
	})
}

func serveRealtime(ctx context.Context, mainServer, review, metrics *http.Server, r config.RuntimeConfig, startup func(string, string) error, reload ...func()) error {
	var certificates *shield.CertReloader
	if r.TLSCert != "" || r.TLSKey != "" {
		var err error
		certificates, err = shield.NewCertReloader(r.TLSCert, r.TLSKey)
		if err != nil {
			return errors.New("cannot load TLS certificate and key")
		}
		if mainServer.TLSConfig == nil {
			mainServer.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		}
		mainServer.TLSConfig.GetCertificate = certificates.GetCertificate
	}
	hup := make(chan os.Signal, 1)
	if len(reload) > 0 || certificates != nil {
		signal.Notify(hup, syscall.SIGHUP)
		defer signal.Stop(hup)
	}
	servers := []*http.Server{mainServer}
	if review != nil {
		servers = append(servers, review)
	}
	if metrics != nil {
		servers = append(servers, metrics)
	}
	var listeners []net.Listener
	for _, s := range servers {
		ln, err := net.Listen("tcp", s.Addr)
		if err != nil {
			for _, l := range listeners {
				l.Close()
			}
			return errors.New("listener unavailable")
		}
		listeners = append(listeners, ln)
	}
	if startup != nil {
		var consoleAddr string
		if review != nil {
			consoleAddr = listeners[1].Addr().String()
		}
		if err := startup(listeners[0].Addr().String(), consoleAddr); err != nil {
			for _, ln := range listeners {
				ln.Close()
			}
			return err
		}
	}
	done := make(chan error, len(servers))
	for i, s := range servers {
		go func() {
			defer listeners[i].Close()
			if i == 0 && certificates != nil {
				done <- s.ServeTLS(listeners[i], "", "")
			} else {
				done <- s.Serve(listeners[i])
			}
		}()
	}
	var result error
	pending := len(servers)
serving:
	for {
		select {
		case <-hup:
			if certificates != nil && certificates.Reload() != nil {
				fmt.Fprintln(os.Stderr, "trailglass: TLS reload rejected, previous certificate retained")
			}
			for _, fn := range reload {
				fn()
			}
		case <-ctx.Done():
			// Readiness is already false. Keep accepting traffic while endpoints propagate.
			time.Sleep(time.Duration(r.DrainDelaySeconds) * time.Second)
			break serving
		case <-done:
			pending--
			result = errors.New("HTTP server failed")
			break serving
		}
	}
	timeout, cancel := context.WithTimeout(context.Background(), time.Duration(r.ShutdownTimeoutSeconds)*time.Second)
	defer cancel()
	for _, s := range servers {
		if err := s.Shutdown(timeout); err != nil {
			s.Close()
			result = errors.New("HTTP shutdown failed")
		}
	}
	for range pending {
		if err := <-done; !errors.Is(err, http.ErrServerClosed) {
			result = errors.New("HTTP server failed")
		}
	}
	return result
}

func formatShieldStartup(w io.Writer, release string, r config.RuntimeConfig, e rules.ExfilBudget, proxyAddr, consoleAddr string) error {
	upstream, err := url.Parse(r.Upstream)
	if err != nil || upstream.Hostname() == "" || (upstream.Scheme != "http" && upstream.Scheme != "https") {
		return invalid
	}
	origin := url.URL{Scheme: upstream.Scheme, Host: upstream.Host}
	var mode string
	switch enforce.Mode(r.Mode) {
	case enforce.ModeShadow:
		mode = "Shadow mode · Observing API exports"
	case enforce.ModeChallenge:
		mode = "Challenge mode · Challenging above threshold"
	case enforce.ModeEnforce:
		mode = "Enforce mode · Limiting exports"
	default:
		return invalid
	}
	scheme := "http"
	if r.TLSCert != "" {
		scheme = "https"
	}
	var buf strings.Builder
	fmt.Fprintf(&buf, "Trailglass %s\n%s\n\n", release, mode)
	field := func(label, value string) { fmt.Fprintf(&buf, "  %-16s %s\n", label, value) }
	field("Proxy", scheme+"://"+proxyAddr)
	field("Upstream", origin.String())
	if consoleAddr != "" {
		field("Console", "http://"+consoleAddr)
	}
	if r.APIPreset {
		field("Preset", "api (in memory)")
		if r.SessionCookie == "" {
			field("Session cookie", "disabled")
		}
	}
	if r.MCPErrorFormat != "" {
		field("MCP errors", r.MCPErrorFormat)
	}
	var identities []string
	if r.SessionCookie != "" || r.SessionHeader != "" && len(r.TrustedProxies) > 0 {
		identities = append(identities, "Session")
	}
	if len(r.CredentialHeaders) > 0 {
		identities = append(identities, "Credential")
	}
	identities = append(identities, "Network fingerprint")
	field("Identity", strings.Join(identities, " → "))
	if len(r.CredentialHeaders) > 0 {
		field("Headers", strings.Join(r.CredentialHeaders, ", "))
	}
	if len(identities) == 1 {
		fmt.Fprintln(&buf, "  For API keys or Bearer tokens, use --credential-headers default.")
	}
	fmt.Fprintln(&buf, "\nDefault budget")
	soft := "Challenge"
	if r.APIPreset {
		soft = "Warn"
	}
	field("Records", fmt.Sprintf("%s at %d · Block at %d", soft, e.ChallengeRecords, e.BlockRecords))
	bytes := "Metered, no limit"
	if e.ChallengeBytes > 0 || e.BlockBytes > 0 {
		bytes = fmt.Sprintf("%s at %d · Block at %d", soft, e.ChallengeBytes, e.BlockBytes)
	}
	field("Bytes", bytes)
	field("Window", time.Duration(e.Window).String())
	scope, warning := cmp.Or(e.BlockScope, "identity"), cmp.Or(e.APIWarning, "pow")
	field("Block scope", scope)
	field("API warning", warning)
	if len(r.CredentialHeaders) == 0 && scope == "identity" && warning == "pow" {
		fmt.Fprintln(&buf, "  For per-route API limits and warning-only soft thresholds, try")
		fmt.Fprintln(&buf, "  trailglass init --preset api --upstream http://127.0.0.1:9000 --out ./tg-api")
	}
	if n := len(e.RouteOverrides); n > 0 {
		field("Route overrides", fmt.Sprint(n))
	}
	return writeColumns(w, buf.String())
}
