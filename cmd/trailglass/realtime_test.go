package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/0xauditx/trailglass/internal/config"
	"github.com/0xauditx/trailglass/internal/rules"
)

func TestRealtimeCommands(t *testing.T) {
	for _, name := range []string{"shield", "authorize"} {
		if err := run([]string{name, "--help"}); !errors.Is(err, flag.ErrHelp) {
			t.Fatal(err)
		}
	}
	for _, args := range [][]string{
		{"shield"}, {"shield", "--upstream", "file:///invalid"}, {"shield", "--tls-key", "alone"},
		{"shield", "--upstream", "http://127.0.0.1", "--console-listen", "0.0.0.0:0"},
		{"authorize", "--listen", "0.0.0.0:0"}, {"authorize", "--adapter", "other"},
		{"authorize", "--trusted-proxies", "invalid"}, {"authorize", "--mode", "invalid"},
	} {
		if err := run(args); !errors.Is(err, invalid) {
			t.Fatal(args, err)
		}
	}
}

func TestRealtimeShutdown(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := serveRealtime(ctx, &http.Server{Addr: "127.0.0.1:0"}, &http.Server{Addr: "127.0.0.1:0"}, &http.Server{Addr: ":0"}, config.DefaultRuntime(), nil); err != nil {
		t.Fatal(err)
	}
}

func TestShieldStartup(t *testing.T) {
	r := config.DefaultRuntime()
	r.Upstream = "https://private:private@origin.example:9000/private?key=private#private"
	e := rules.ExfilBudget{Window: rules.Window(time.Minute), Limits: rules.Limits{ChallengeRecords: 250, BlockRecords: 500}}
	const hint = "For API keys or Bearer tokens, use --credential-headers default."
	for _, tc := range []struct{ mode, line string }{
		{"shadow", "Shadow mode · Observing API exports"},
		{"challenge", "Challenge mode · Challenging above threshold"},
		{"enforce", "Enforce mode · Limiting exports"},
	} {
		r.Mode = tc.mode
		var out strings.Builder
		var consoleAddr string
		want := []string{"Trailglass 6.4.0", tc.line, "Proxy", "Upstream", "https://origin.example:9000", "Identity", "Network fingerprint", "Default budget", "Records", "Challenge at 250 · Block at 500", "Bytes", "Window", "1m0s", "Block scope", "identity", "API warning", "pow"}
		omit := []string{"private"}
		if r.Mode == "shadow" {
			want = append(want, "http://127.0.0.1:8081", hint, "trailglass init --preset api", "Metered, no limit")
			omit = append(omit, "Console", "Route overrides")
		} else {
			consoleAddr = "127.0.0.1:8788"
			r.TLSCert, r.TLSKey = "private", "private"
			r.CredentialHeaders = []string{"Authorization", "X-API-Key"}
			e.ChallengeBytes, e.BlockBytes = 1024, 2048
			e.RouteOverrides = []rules.RouteOverride{{PathPrefix: "/private"}}
			want = append(want, "https://127.0.0.1:8081", "Console", "http://127.0.0.1:8788", "Authorization, X-API-Key", "Challenge at 1024 · Block at 2048", "Route overrides")
			omit = append(omit, hint, "trailglass init --preset api", "Metered, no limit")
		}
		if err := formatShieldStartup(&out, "6.4.0", r, e, "127.0.0.1:8081", consoleAddr); err != nil {
			t.Fatal(err)
		}
		checkColumns(t, out.String())
		for _, part := range want {
			if !strings.Contains(out.String(), part) {
				t.Errorf("missing %q in %q", part, out.String())
			}
		}
		for _, part := range omit {
			if strings.Contains(out.String(), part) {
				t.Errorf("unexpected %q", part)
			}
		}
	}
	r.Upstream = "http://" + strings.Repeat("a", 60) + "." + strings.Repeat("b", 60) + ".example"
	var long strings.Builder
	if err := formatShieldStartup(&long, "dev", r, e, "127.0.0.1:8081", ""); err != nil {
		t.Fatal(err)
	}
	checkColumns(t, long.String())
}

func TestShieldStartupBindFailure(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	out, diag := runCLI(t, 1, "shield", "--upstream", "http://127.0.0.1:9000", "--listen", "127.0.0.1:0", "--metrics-listen", ln.Addr().String())
	if out != "" || strings.Contains(diag, "Shadow mode") || !strings.Contains(diag, "listener unavailable") {
		t.Fatal(out, diag)
	}
}

func TestShieldStartupAuditStdout(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, "[]")
	}))
	defer origin.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestCLIEntryPoint$", "--", "shield", "--listen", "127.0.0.1:0", "--console-listen", "127.0.0.1:0", "--upstream", origin.URL+"/private?key=private", "--audit-log", "-")
	var out bytes.Buffer
	cmd.Stdout = &out
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cmd.ProcessState == nil {
			cancel()
			cmd.Wait()
		}
	}()
	var proxy, consoleURL string
	scanner := bufio.NewScanner(stderr)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 2 {
			continue
		}
		switch fields[0] {
		case "Proxy":
			proxy = fields[1]
		case "Console":
			consoleURL = fields[1]
		case "Upstream":
			if fields[1] != origin.URL {
				t.Fatal("unsanitized upstream")
			}
		}
		if fields[0] == "Window" {
			break
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Timeout: 3 * time.Second}
	defer client.CloseIdleConnections()
	for _, addr := range []string{proxy, consoleURL} {
		if !strings.HasPrefix(addr, "http://127.0.0.1:") || strings.HasSuffix(addr, ":0") {
			t.Fatal("missing bound address")
		}
		resp, err := client.Get(addr + "/healthz")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatal(resp.StatusCode)
		}
	}
	if err := cmd.Process.Signal(os.Interrupt); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	if bytes.Count(out.Bytes(), []byte("\n")) != 1 || !json.Valid(out.Bytes()) {
		t.Fatal("expected a single audit JSON record on stdout")
	}
}
