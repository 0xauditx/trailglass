package main

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/0xauditx/trailglass/internal/console"
	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/gateway"
	"github.com/0xauditx/trailglass/internal/live"
	"github.com/0xauditx/trailglass/internal/remediate"
	"github.com/0xauditx/trailglass/internal/shield"
)

func realtime(command string, args []string) (err error) {
	f := flags(command)
	var cfg shield.Config
	var upstream, addr, cert, key, consoleAddr, operatorFile, adapter, tokenFile string
	var failOpen = true
	if command == "shield" {
		f.StringVar(&upstream, "upstream", "", "HTTP(S) origin")
		f.StringVar(&addr, "listen", "127.0.0.1:8080", "proxy listener")
		f.StringVar(&cert, "tls-cert", "", "TLS certificate file")
		f.StringVar(&key, "tls-key", "", "TLS private key file")
		f.StringVar(&consoleAddr, "console-listen", "", "optional loopback war-room listener (127.0.0.1:8787)")
		f.StringVar(&operatorFile, "operator-token-file", "", "protected console token file")
		f.BoolVar(&failOpen, "fail-open", true, "allow on coordinator overload except verified restrictions")
	} else {
		f.StringVar(&addr, "listen", "127.0.0.1:8790", "gateway listener")
		f.StringVar(&adapter, "adapter", "envoy", "envoy | nginx | traefik")
		f.StringVar(&tokenFile, "token-file", "", "Bearer token for observation and off-loopback authorization")
	}
	f.StringVar(&cfg.Tenant, "tenant", "local", "tenant reference")
	remediation := f.String("remediate-config", "", "optional adapter configuration (dry run by default)")
	enable := f.Bool("enable-apply", false, "enable live remediation writes")
	mode := f.String("mode", "shadow", "shadow | challenge | enforce")
	configPath := f.String("config", "", "engine configuration")
	proxies := f.String("trusted-proxies", "", "comma-separated trusted gateway CIDRs")
	paths := f.String("decoy-paths", "", "comma-separated opt-in routes or default")
	templates := f.String("route-templates", "", "comma-separated templates with {id} placeholders")
	f.StringVar(&cfg.SessionCookie, "session-cookie", "", "session cookie to pseudonymize")
	f.StringVar(&cfg.SessionHeader, "session-header", "", "trusted session reference header")
	f.StringVar(&cfg.ActorHeader, "actor-header", "", "trusted actor reference header")
	f.StringVar(&cfg.WorkloadHeader, "workload-header", "", "trusted workload class header")
	f.IntVar(&cfg.Difficulty, "pow-difficulty", 16, "proof-of-work bits (12..22)")
	networkKey := f.String("network-key-file", "", "optional stable network HMAC key")
	if err := parse(f, args); err != nil {
		return err
	}
	if (cert == "") != (key == "") || addr == "" || *networkKey == "-" || tokenFile == "-" {
		return invalid
	}
	if *proxies != "" {
		for _, raw := range strings.Split(*proxies, ",") {
			prefix, err := netip.ParsePrefix(raw)
			if err != nil {
				return invalid
			}
			cfg.TrustedProxies = append(cfg.TrustedProxies, prefix)
		}
	}
	if *paths == "default" {
		cfg.DecoyPaths = enforce.DefaultDecoyPaths
	} else if *paths != "" {
		cfg.DecoyPaths = strings.Split(*paths, ",")
	}
	if *templates != "" {
		cfg.Templates = strings.Split(*templates, ",")
	}
	engineConfig, err := loadConfig(*configPath)
	if err != nil {
		return err
	}
	if *networkKey != "" {
		cfg.NetworkKey, err = readSmall(*networkKey, 4096)
		if err != nil {
			return err
		}
		defer clear(cfg.NetworkKey)
		if len(cfg.NetworkKey) < 32 {
			return invalid
		}
	}
	opts := live.Options{Engine: engineConfig, Mode: enforce.Mode(*mode), FailOpen: failOpen}
	if *enable && *remediation == "" || operatorFile != "" && (consoleAddr == "" || operatorFile == "-") || !opts.Mode.Valid() {
		return invalid
	}
	var dispatcher *remediate.Dispatcher
	if *remediation != "" {
		dispatcher, err = openRemediation(*remediation, "", *enable)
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
	var mainServer, review *http.Server
	if command == "shield" {
		proxy, err := shield.New(upstream, cfg, c)
		if err != nil {
			return invalid
		}
		defer proxy.Close()
		mainServer = shield.Server(addr, proxy)
		if consoleAddr != "" {
			options := console.LiveOptions{Tenant: cfg.Tenant}
			if dispatcher != nil {
				options.Remediation = dispatcher
			}
			if operatorFile != "" {
				b, err := readSmall(operatorFile, 4096)
				if err != nil {
					return err
				}
				defer clear(b)
				options.Token = bytes.TrimSpace(b)
				if len(options.Token) == 0 {
					return invalid
				}
			}
			ui, err := console.NewLive(consoleAddr, c, options)
			if err != nil {
				return invalid
			}
			defer ui.Close()
			review = ui.HTTP
		}
	} else {
		var token []byte
		if tokenFile != "" {
			b, err := readSmall(tokenFile, 4096)
			if err != nil {
				return err
			}
			defer clear(b)
			token = bytes.TrimSpace(b)
			if len(token) == 0 || bytes.IndexFunc(token, func(r rune) bool { return r < 33 || r > 126 }) >= 0 {
				return invalid
			}
		}
		server, err := gateway.New(addr, adapter, token, cfg, c)
		if err != nil {
			return invalid
		}
		mainServer = server.HTTP
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return serveRealtime(ctx, mainServer, review, cert, key)
}

func serveRealtime(ctx context.Context, mainServer, review *http.Server, cert, key string) error {
	servers := []*http.Server{mainServer}
	if review != nil {
		servers = append(servers, review)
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
	done := make(chan error, len(servers))
	for i, s := range servers {
		go func() {
			defer listeners[i].Close()
			if i == 0 && cert != "" {
				done <- s.ServeTLS(listeners[i], cert, key)
			} else {
				done <- s.Serve(listeners[i])
			}
		}()
	}
	var result error
	pending := len(servers)
	select {
	case <-ctx.Done():
	case <-done:
		pending--
		result = errors.New("HTTP server failed")
	}
	timeout, cancel := context.WithTimeout(context.Background(), 5*time.Second)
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
