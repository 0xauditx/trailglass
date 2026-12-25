package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/0xauditx/trailglass/internal/config"
	"github.com/0xauditx/trailglass/internal/console"
	"github.com/0xauditx/trailglass/internal/engine"
	"github.com/0xauditx/trailglass/internal/ingest"
	"github.com/0xauditx/trailglass/internal/observability"
)

func serve(args []string) error {
	f := flags("serve")
	addr := f.String("listen", console.DefaultAddr, "loopback console address")
	input := f.String("ingest-listen", ingest.DefaultAddr, "NDJSON listener")
	path := f.String("config", "", "engine configuration")
	auth := f.String("ingest-token-file", "", "local Bearer token file, required off loopback")
	dest := f.String("output", "", "new findings JSONL file (default stdout)")
	if err := parse(f, args); err != nil {
		return err
	}
	c, err := loadConfig(*path)
	if err != nil {
		return err
	}
	m := new(observability.Metrics)
	ui, err := console.New(*addr, m)
	if err != nil {
		return fmt.Errorf("%w: %v", invalid, err)
	}
	var token []byte
	if *auth != "" {
		if *auth == "-" {
			return invalid
		}
		b, err := readSmall(*auth, 4096)
		if err != nil {
			return err
		}
		defer clear(b)
		token = bytes.TrimSpace(b)
		if len(token) == 0 || bytes.IndexFunc(token, func(r rune) bool { return r < 33 || r > 126 }) != -1 {
			return invalid
		}
	}
	api, err := ingest.NewServer(*input, token, 32, c.EventMaxBytes, m)
	clear(token)
	if err != nil {
		return fmt.Errorf("%w: %v", invalid, err)
	}
	return output(*dest, func(w io.Writer) error {
		enc := json.NewEncoder(w)
		var writeErr error
		e, err := engine.NewWithSink(c, engine.Sink{OnFinding: func(f engine.Finding) {
			m.Finding(f)
			if writeErr == nil {
				writeErr = enc.Encode(f)
			}
		}})
		if err != nil {
			return err
		}
		var window console.LiveWindow
		publish := func() error {
			m.Update(e.Counters())
			if writeErr != nil {
				return writeErr
			}
			snapshot, err := window.Snapshot(e.Snapshot(), c.SessionTTL.Std())
			if err != nil {
				return err
			}
			ui.Publish(snapshot)
			return nil
		}
		if err := publish(); err != nil {
			return err
		}
		return listen(ui, api, func() error { return consume(api, e, c, m, &window, publish) })
	})
}

// The engine and simulator are owned by this one goroutine. Between batches
// advance relative to the source watermark, even for dated local test logs.
func consume(api *ingest.Server, e *engine.Engine, c config.Config, m *observability.Metrics, window *console.LiveWindow, publish func() error) error {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	var anchor, last, watermark time.Time
	for {
		select {
		case batch, ok := <-api.Batches():
			if !ok {
				return nil
			}
			for _, v := range batch {
				before := e.Counters().EventsProcessed
				start := time.Now()
				if err := e.Process(v); err != nil {
					return err
				}
				m.Observe(time.Since(start))
				if before != e.Counters().EventsProcessed {
					window.Add(v)
				}
				if v.ObservedAt.After(watermark) {
					watermark = v.ObservedAt
					anchor = time.Now()
				}
			}
			last = time.Now()
			if err := publish(); err != nil {
				return err
			}
		case now := <-ticker.C:
			if anchor.IsZero() || now.Sub(last) > max(c.SessionTTL, c.ActorTTL, c.D02.Lifetime, c.PlanTTL).Std()+2*time.Second {
				continue
			}
			e.AdvanceClock(watermark.Add(now.Sub(anchor)))
			if err := publish(); err != nil {
				return err
			}
		}
	}
}

// Bind both sockets before publishing readiness. Close admission first on
// shutdown, drain every accepted batch, and unblock streaming handlers.
func listen(ui *console.Server, api *ingest.Server, worker func() error) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	servers := []*http.Server{ui.HTTP}
	if api != nil {
		servers = append(servers, api.HTTP)
	}
	var listeners []net.Listener
	for _, s := range servers {
		l, err := net.Listen("tcp", s.Addr)
		if err != nil {
			for _, prev := range listeners {
				prev.Close()
			}
			return errors.New("local listener unavailable")
		}
		listeners = append(listeners, l)
		// The default HTTP server logger may include a client's remote address.
		s.ErrorLog = log.New(io.Discard, "", 0)
	}
	done := make(chan error, len(servers)+1)
	pending := len(servers)
	if worker != nil {
		pending++
		go func() { done <- worker() }()
	}
	for i, s := range servers {
		go func() {
			err := s.Serve(listeners[i])
			if errors.Is(err, http.ErrServerClosed) {
				err = nil
			}
			done <- err
		}()
	}
	fmt.Fprintln(os.Stderr, "Trailglass console http://"+listeners[0].Addr().String()+" · passive dry run")
	var result error
	select {
	case <-ctx.Done():
	case result = <-done:
		pending--
	}
	if api != nil {
		api.Stop()
	}
	ui.Close()
	deadline, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, s := range servers {
		if err := s.Shutdown(deadline); err != nil {
			result = errors.Join(result, err, s.Close())
		}
	}
	for ; pending > 0; pending-- {
		select {
		case err := <-done:
			result = errors.Join(result, err)
		case <-deadline.Done():
			return errors.Join(result, deadline.Err())
		}
	}
	return result
}
