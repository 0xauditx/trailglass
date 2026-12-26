package store

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const maxReply = 1 << 20

var errReply = errors.New("invalid or oversized Redis reply")
var errCommand = errors.New("Redis rejected command")
var errDial = errors.New("Redis dial failed")
var ErrCircuitOpen = errors.New("Redis circuit open")

type RedisOptions struct {
	Timeout         time.Duration
	PoolSize        int
	CAFile          string
	TLSCertFile     string
	TLSKeyFile      string
	CircuitFailures int
	CircuitCooldown time.Duration
}

// RedisStats counts completed commands, including startup PING and fast failures.
type RedisStats struct {
	Commands       uint64
	Errors         uint64
	CircuitOpen    bool
	CircuitTrips   uint64
	TotalLatencyNS uint64
}

// StatsProvider is optional for stores that expose command metrics.
type StatsProvider interface {
	Stats() RedisStats
}

type Redis struct {
	address, username, password, db string
	tlsConfig                       *tls.Config
	timeout                         time.Duration
	slots                           chan struct{}
	failureLimit                    int
	cooldown                        time.Duration
	mu                              sync.Mutex
	idle                            []net.Conn
	closed                          bool
	stats                           RedisStats
	failures                        int
	probeAfter                      time.Time
	probing                         bool
}

// ValidRedisURL applies the same endpoint and userinfo checks during init and startup.
func ValidRedisURL(u *url.URL) bool {
	if u == nil || (u.Scheme != "redis" && u.Scheme != "rediss") || u.Hostname() == "" || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	if password, _ := u.User.Password(); u.User != nil && password == "" {
		return false
	}
	port, err := strconv.ParseUint(u.Port(), 10, 16)
	if err != nil || port == 0 {
		return false
	}
	if db := strings.TrimPrefix(u.Path, "/"); db != "" {
		_, err = strconv.ParseUint(db, 10, 31)
		return err == nil
	}
	return true
}

// OpenRedis verifies the endpoint and credentials before admitting traffic.
// A zero timeout selects 50 ms per command, including pool admission.
func OpenRedis(ctx context.Context, raw string, timeout time.Duration) (*Redis, error) {
	return OpenRedisWithOptions(ctx, raw, RedisOptions{Timeout: timeout})
}

// OpenRedisWithOptions defaults to 50 ms, eight connections and a five-second
// cooldown after five consecutive transport failures.
func OpenRedisWithOptions(ctx context.Context, raw string, opts RedisOptions) (*Redis, error) {
	u, err := url.Parse(raw)
	if err != nil || !ValidRedisURL(u) || opts.Timeout < 0 || opts.PoolSize < 0 || opts.PoolSize > 128 ||
		opts.CircuitFailures < 0 || opts.CircuitFailures > 1000 || opts.CircuitCooldown < 0 ||
		(opts.TLSCertFile == "") != (opts.TLSKeyFile == "") ||
		opts.CAFile == "-" || opts.TLSCertFile == "-" || opts.TLSKeyFile == "-" ||
		u.Scheme != "rediss" && (opts.CAFile != "" || opts.TLSCertFile != "") {
		return nil, ErrInvalid
	}
	if opts.Timeout == 0 {
		opts.Timeout = 50 * time.Millisecond
	}
	if opts.PoolSize == 0 {
		opts.PoolSize = 8
	}
	if opts.CircuitFailures == 0 {
		opts.CircuitFailures = 5
	}
	if opts.CircuitCooldown == 0 {
		opts.CircuitCooldown = 5 * time.Second
	}
	password, _ := u.User.Password()
	r := &Redis{
		address: u.Host, username: u.User.Username(), password: password, db: strings.TrimPrefix(u.Path, "/"),
		timeout: opts.Timeout, slots: make(chan struct{}, opts.PoolSize),
		failureLimit: opts.CircuitFailures, cooldown: opts.CircuitCooldown,
	}
	if u.Scheme == "rediss" {
		r.tlsConfig = &tls.Config{ServerName: u.Hostname(), MinVersion: tls.VersionTLS12}
		if opts.CAFile != "" {
			r.tlsConfig.RootCAs, err = redisRoots(opts.CAFile)
			if err != nil {
				return nil, err
			}
		}
		if opts.TLSCertFile != "" {
			pair, err := tls.LoadX509KeyPair(opts.TLSCertFile, opts.TLSKeyFile)
			if err != nil {
				return nil, fmt.Errorf("load Redis client certificate: %w", err)
			}
			r.tlsConfig.Certificates = []tls.Certificate{pair}
		}
	}
	if err = r.Ping(ctx); err != nil {
		return nil, errors.Join(err, r.Close())
	}
	return r, nil
}

func redisRoots(path string) (*x509.CertPool, error) {
	const maxPEM = 1 << 20
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(f, maxPEM+1))
	if err = errors.Join(err, f.Close()); err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if len(data) > maxPEM || !pool.AppendCertsFromPEM(data) {
		return nil, fmt.Errorf("invalid or oversized Redis CA file: %w", ErrInvalid)
	}
	return pool, nil
}

func (r *Redis) connect(ctx context.Context, generation uint64) (net.Conn, error) {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil, ErrClosed
	}
	// A command queued for a slot may predate the current circuit trip.
	if generation != r.stats.CircuitTrips {
		r.mu.Unlock()
		return nil, ErrCircuitOpen
	}
	if n := len(r.idle); n > 0 {
		c := r.idle[n-1]
		r.idle = r.idle[:n-1]
		r.mu.Unlock()
		return c, nil
	}
	r.mu.Unlock()
	var c net.Conn
	var err error
	if r.tlsConfig != nil {
		c, err = (&tls.Dialer{Config: r.tlsConfig}).DialContext(ctx, "tcp", r.address)
	} else {
		c, err = (&net.Dialer{}).DialContext(ctx, "tcp", r.address)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errDial, err)
	}
	auth := []string{"AUTH", r.password}
	if r.username != "" {
		auth = []string{"AUTH", r.username, r.password}
	}
	for _, init := range [][]string{auth, {"SELECT", r.db}} {
		if init[1] == "" {
			continue
		}
		v, err := exchange(ctx, c, init...)
		if err != nil || v != simple("OK") {
			if err == nil {
				err = errReply
			}
			return nil, errors.Join(err, c.Close())
		}
	}
	return c, nil
}

func (r *Redis) Stats() RedisStats {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.stats
}

func (r *Redis) command(parent context.Context, args ...string) (any, error) {
	start := time.Now()
	r.mu.Lock()
	generation := r.stats.CircuitTrips
	probe := r.stats.CircuitOpen
	var v any
	var err error
	switch {
	case r.closed:
		err = ErrClosed
	case probe && (r.probing || start.Before(r.probeAfter)):
		err = ErrCircuitOpen
	case parent.Err() != nil:
		err = parent.Err()
	default:
		r.probing = probe
		r.mu.Unlock()
		v, err = r.execute(parent, generation, args...)
		r.mu.Lock()
		// Late completions from before a trip cannot close or extend it.
		if generation == r.stats.CircuitTrips {
			r.probing = false
			r.recordResult(err, probe)
		}
	}
	r.stats.Commands++
	if err != nil {
		r.stats.Errors++
	}
	r.stats.TotalLatencyNS += uint64(time.Since(start))
	r.mu.Unlock()
	return v, err
}

func transportFailure(err error) bool {
	var networkErr net.Error
	return errors.Is(err, errDial) || errors.As(err, &networkErr) || errors.Is(err, net.ErrClosed) ||
		errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, io.ErrShortWrite) || errors.Is(err, io.ErrClosedPipe)
}

// A Redis error response still demonstrates that the transport is working.
func (r *Redis) recordResult(err error, probe bool) {
	if errors.Is(err, context.Canceled) || errors.Is(err, ErrClosed) {
		return
	}
	if err == nil || !transportFailure(err) {
		r.failures = 0
		r.stats.CircuitOpen = false
		return
	}
	r.failures++
	if probe || r.failures >= r.failureLimit {
		r.stats.CircuitOpen = true
		r.stats.CircuitTrips++
		r.probeAfter = time.Now().Add(r.cooldown)
	}
}

func (r *Redis) execute(parent context.Context, generation uint64, args ...string) (any, error) {
	ctx, cancel := context.WithTimeout(parent, r.timeout)
	defer cancel()
	select {
	case r.slots <- struct{}{}:
		defer func() { <-r.slots }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c, err := r.connect(ctx, generation)
	if err != nil {
		return nil, err
	}
	v, err := exchange(ctx, c, args...)
	r.mu.Lock()
	if err != nil || r.closed {
		r.mu.Unlock()
		return v, errors.Join(err, c.Close())
	}
	r.idle = append(r.idle, c)
	r.mu.Unlock()
	return v, nil
}

func (r *Redis) Ping(ctx context.Context) error {
	v, err := r.command(ctx, "PING")
	if err == nil && v != simple("PONG") {
		return errReply
	}
	return err
}
func (r *Redis) Close() error {
	r.mu.Lock()
	r.closed = true
	idle := r.idle
	r.idle = nil
	r.mu.Unlock()
	var err error
	for _, c := range idle {
		err = errors.Join(err, c.Close())
	}
	return err
}

func exchange(ctx context.Context, c net.Conn, args ...string) (any, error) {
	deadline, _ := ctx.Deadline()
	if err := c.SetDeadline(deadline); err != nil {
		return nil, err
	}
	var b bytes.Buffer
	fmt.Fprintf(&b, "*%d\r\n", len(args))
	for _, a := range args {
		fmt.Fprintf(&b, "$%d\r\n%s\r\n", len(a), a)
	}
	if _, err := b.WriteTo(c); err != nil {
		return nil, err
	}
	return readReply(c)
}

type simple string

func readReply(src io.Reader) (any, error) {
	limit := &io.LimitedReader{R: src, N: maxReply}
	rd := bufio.NewReader(limit)
	var parse func(int) (any, error)
	parse = func(depth int) (any, error) {
		if depth > 2 {
			return nil, errReply
		}
		line, err := rd.ReadSlice('\n')
		if err != nil {
			return nil, err
		}
		if len(line) < 3 || line[len(line)-2] != '\r' {
			return nil, errReply
		}
		body := line[1 : len(line)-2]
		switch line[0] {
		case '+':
			return simple(body), nil
		case '-':
			return nil, errCommand // Never echo server text or credentials.
		case ':', '$', '*':
		default:
			return nil, errReply
		}
		n, err := strconv.ParseInt(string(body), 10, 64)
		if err != nil {
			return nil, errReply
		}
		if line[0] == ':' {
			return n, nil
		}
		if n == -1 && line[0] == '$' {
			return nil, nil
		}
		left := limit.N + int64(rd.Buffered())
		if n < 0 || n > left {
			return nil, errReply
		}
		if line[0] == '$' {
			if n+2 > left {
				return nil, errReply
			}
			data := make([]byte, n+2)
			if _, err = io.ReadFull(rd, data); err != nil {
				return nil, err
			}
			if data[n] != '\r' || data[n+1] != '\n' {
				return nil, errReply
			}
			return string(data[:n]), nil
		}
		if n > left/3 || n > 65536 {
			return nil, errReply
		}
		var values []any
		for range n {
			x, err := parse(depth + 1)
			if err != nil {
				return nil, err
			}
			values = append(values, x)
		}
		return values, nil
	}
	return parse(0)
}
