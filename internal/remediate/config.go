package remediate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path/filepath"
	"time"

	"github.com/0xauditx/trailglass/internal/config"
	"github.com/0xauditx/trailglass/internal/enforce"
)

type Config struct {
	Resolver      *IPResolver       `json:"-"`
	Journal       string            `json:"journal"`
	EnableApply   bool              `json:"-"`
	Workers       int               `json:"workers"`
	Failures      int               `json:"failures"`
	Cooldown      config.Duration   `json:"cooldown"`
	SweepInterval config.Duration   `json:"sweep_interval"`
	Cloudflare    *CloudflareConfig `json:"cloudflare"`
	Identity      *IdentityConfig   `json:"identity"`
	Notify        []NotifyConfig    `json:"notify"`
	Blockfile     *BlockfileConfig  `json:"blockfile"`
}

var errConfig = errors.New("invalid remediation configuration")
var errRequest = errors.New("adapter request failed")

// Only literal loopback endpoints may opt out of TLS. Never follow a
// redirect with credentials or include request URLs in receipts.
func endpoint(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return false
	}
	ip, _ := netip.ParseAddr(u.Hostname())
	return u.Scheme == "https" || u.Scheme == "http" && ip.IsLoopback()
}

func newClient() *http.Client {
	return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		DialContext:         (&net.Dialer{Timeout: 3 * time.Second}).DialContext,
		TLSHandshakeTimeout: 3 * time.Second, IdleConnTimeout: 30 * time.Second,
		MaxIdleConns: 32, MaxConnsPerHost: 16, MaxIdleConnsPerHost: 8,
	}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func request(ctx context.Context, client *http.Client, method, raw string, body []byte, headers http.Header, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, raw, bytes.NewReader(body))
	if err != nil {
		return errRequest
	}
	for k, v := range headers {
		req.Header[k] = v
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return errRequest
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("adapter HTTP %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20+1))
	if err != nil || len(b) > 1<<20 || out != nil && json.Unmarshal(b, out) != nil {
		return errRequest
	}
	return nil
}

type adapter struct {
	name        string
	notifyOnly  bool
	reversible  bool
	accepts     func(enforce.DecisionRecord) bool
	recoverable func(Receipt) bool
	execute     func(context.Context, *Receipt) error
	close       func()
	seed        func(Receipt) error
	reconcile   func(context.Context) error
	breaker     breaker
}

func (d *Dispatcher) configure(cfg Config) error {
	if cfg.Cloudflare != nil {
		a, err := cloudflare(*cfg.Cloudflare, d.client, cfg.Resolver, d.log.write)
		if err != nil {
			return err
		}
		d.adapters[a.name] = a
	}
	if cfg.Identity != nil {
		a, err := identity(*cfg.Identity, d.client)
		if err != nil {
			return err
		}
		d.adapters[a.name] = a
	}
	for _, n := range cfg.Notify {
		a, err := notifier(n, d.client)
		if err != nil || d.adapters[a.name] != nil {
			return errConfig
		}
		d.adapters[a.name] = a
	}
	if cfg.Blockfile != nil {
		block, err := filepath.Abs(cfg.Blockfile.Path)
		journal, jerr := filepath.Abs(cfg.Journal)
		if err != nil || jerr != nil || block == journal {
			return errConfig
		}
		a, err := blockfile(*cfg.Blockfile, cfg.Resolver, cfg.EnableApply)
		if err != nil {
			return err
		}
		d.adapters[a.name] = a
	}
	if len(d.adapters) == 0 {
		return errConfig
	}
	return nil
}

func (a *adapter) canRecover(r Receipt) bool {
	if a.recoverable != nil {
		return a.recoverable(r)
	}
	return a.accepts(enforce.DecisionRecord{TenantRef: r.TenantRef, TargetRef: r.TargetRef, Scope: r.Scope})
}
