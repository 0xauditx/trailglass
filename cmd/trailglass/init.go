package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/0xauditx/trailglass/internal/config"
	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/event"
	"github.com/0xauditx/trailglass/internal/store"
)

func validPort(raw string) bool {
	port, err := strconv.ParseUint(raw, 10, 16)
	return err == nil && port > 0
}

func validListener(addr string) bool {
	host, port, err := net.SplitHostPort(addr)
	return err == nil && validPort(port) && !strings.ContainsAny(host, " /\t\r\n")
}

func validStoreURL(u *url.URL) bool {
	return store.ValidRedisURL(u)
}

func validRuntime(r config.RuntimeConfig) bool {
	if !event.ValidRef(r.Tenant) || !enforce.Mode(r.Mode).Valid() || r.PoWDifficulty < 12 || r.PoWDifficulty > 22 ||
		r.EnableApply && r.RemediateConfig == "" || r.OperatorTokenFile != "" && r.ConsoleListen == "" {
		return false
	}
	if r.Upstream != "" {
		u, err := url.Parse(r.Upstream)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil || u.Fragment != "" || strings.HasSuffix(u.Host, ":") || u.Port() != "" && !validPort(u.Port()) {
			return false
		}
	}
	if r.SessionCookie != "" && (&http.Cookie{Name: r.SessionCookie}).Valid() != nil {
		return false
	}
	if r.Listen != "" && !validListener(r.Listen) {
		return false
	}
	if r.ConsoleListen != "" {
		addr, err := netip.ParseAddrPort(r.ConsoleListen)
		if err != nil || !addr.Addr().IsLoopback() || addr.Port() == 0 || r.ConsoleListen == r.Listen {
			return false
		}
	}
	return true
}

// Exclusive creation keeps a concurrent init from replacing any existing file.
func writeNew(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if err = f.Chmod(mode); err == nil {
		_, err = f.Write(data)
	}
	return errors.Join(err, f.Close())
}

func explicitFlags(f *flag.FlagSet) map[string]bool {
	set := make(map[string]bool)
	f.Visit(func(v *flag.Flag) { set[v.Name] = true })
	return set
}

func initCommand(args []string) error {
	f := flags("init")
	r := config.DefaultRuntime()
	out := f.String("out", "", "new or empty deployment directory")
	preset := f.String("preset", "", "api defaults to shadow mode, credential headers and route budgets")
	f.StringVar(&r.Upstream, "upstream", "", "HTTP(S) origin")
	f.StringVar(&r.Listen, "listen", "127.0.0.1:8080", "shield listener")
	f.StringVar(&r.ConsoleListen, "console-listen", "127.0.0.1:8787", "loopback console listener")
	f.StringVar(&r.MetricsListen, "metrics-listen", "", "optional HTTP listener for /metrics and /healthz")
	f.StringVar(&r.Tenant, "tenant", "production", "tenant reference")
	f.StringVar(&r.Mode, "mode", r.Mode, "shadow | challenge | enforce")
	f.StringVar(&r.AuditLog, "audit-log", "", "decision JSONL file or - for stdout")
	f.StringVar(&r.StoreURL, "store-url", "", "redis:// or rediss:// endpoint")
	f.StringVar(&r.StoreURLFile, "store-url-file", "", "file containing the Redis state URL")
	f.IntVar(&r.StorePoolSize, "store-pool-size", 0, "Redis connection limit (1..128, 0 selects 8)")
	f.StringVar(&r.StoreCAFile, "store-ca-file", "", "PEM root CA file for rediss")
	f.StringVar(&r.StoreTLSCert, "store-tls-cert", "", "client certificate file for rediss")
	f.StringVar(&r.StoreTLSKey, "store-tls-key", "", "client private key file for rediss")
	f.StringVar(&r.SessionCookie, "session-cookie", "sid", "session cookie name")
	split := func(value string) []string {
		items := strings.Split(value, ",")
		for i := range items {
			items[i] = strings.Trim(items[i], " \t")
		}
		return items
	}
	f.Func("credential-headers", "ordered credential headers or default (Authorization,X-API-Key)", func(value string) error {
		var err error
		r.CredentialHeaders, err = config.NormalizeCredentialHeaders(split(value))
		return err
	})
	graphql := f.String("graphql-paths", "", "comma-separated exact GraphQL paths")
	mcp := f.String("mcp-paths", "", "comma-separated exact MCP paths")
	trusted := f.String("trusted-proxies", "", "comma-separated trusted gateway CIDRs")
	f.BoolVar(&r.EnableSimulatedWrites, "enable-simulated-writes", false, "isolate simulated writes")
	if err := parse(f, args); err != nil {
		return err
	}
	switch *preset {
	case "":
	case "api":
		set := explicitFlags(f)
		if !set["mode"] {
			r.Mode = "shadow"
		}
		if !set["credential-headers"] {
			r.CredentialHeaders = []string{"Authorization", "X-API-Key"}
		}
		if !set["session-cookie"] {
			r.SessionCookie = ""
		}
	default:
		return invalid
	}
	if *out == "" || r.Upstream == "" || r.Listen == "" || !validRuntime(r) || !r.ValidStoreSource() {
		return invalid
	}
	if addr := r.MetricsListen; addr != "" && (!validListener(addr) || addr == r.Listen || addr == r.ConsoleListen) {
		return invalid
	}
	if *graphql != "" {
		r.GraphQLPaths = split(*graphql)
	}
	if *mcp != "" {
		r.MCPPaths = split(*mcp)
	}
	if *trusted != "" {
		for cidr := range strings.SplitSeq(*trusted, ",") {
			r.TrustedProxies = append(r.TrustedProxies, strings.TrimSpace(cidr))
		}
	}
	if _, err := edgeConfig(r); err != nil {
		return err
	}
	mode := os.FileMode(0644)
	if r.StoreURL != "" {
		u, err := url.Parse(r.StoreURL)
		if err != nil || !validStoreURL(u) {
			return invalid
		}
		if u.User != nil {
			mode = 0600
		}
	}

	dir, err := filepath.Abs(*out)
	if err != nil {
		return err
	}
	r.StateDir = filepath.Join(dir, "state")
	r.RulesDir = filepath.Join(dir, "rules")
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if _, err = config.LoadRuntime(bytes.NewReader(data)); err != nil {
		return invalid
	}
	packs, err := effectivePacks("")
	if err != nil {
		return err
	}
	if *preset == "api" {
		if err := updateBudget(packs, map[string]json.RawMessage{
			"block_scope": json.RawMessage(`"route"`),
			"api_warning": json.RawMessage(`"observe"`),
		}); err != nil {
			return err
		}
	}
	if err = os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() {
		return invalid
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	_, err = d.Readdirnames(1)
	if closeErr := d.Close(); closeErr != nil {
		return closeErr
	}
	if err != io.EOF {
		return fmt.Errorf("%w: output directory must be empty", invalid)
	}
	if err = os.Mkdir(r.StateDir, 0700); err != nil {
		return err
	}
	if _, err = store.LoadOrCreateKeys(filepath.Join(r.StateDir, "keys.json")); err != nil {
		return err
	}
	if err = os.Mkdir(r.RulesDir, 0755); err != nil {
		return err
	}
	if err = os.Chmod(r.RulesDir, 0755); err != nil {
		return err
	}
	for _, name := range packNames {
		if err = writeNew(filepath.Join(r.RulesDir, name), packs[name].Data, 0644); err != nil {
			return err
		}
	}
	path := filepath.Join(dir, "runtime.json")
	if err = writeNew(path, data, mode); err != nil {
		return err
	}
	quoted := "'" + strings.ReplaceAll(path, "'", "'\\''") + "'"
	_, err = fmt.Fprintf(os.Stdout, "trailglass doctor --runtime-config %s\ntrailglass shield --runtime-config %s\n", quoted, quoted)
	return err
}
