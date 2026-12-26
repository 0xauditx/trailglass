package store

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const maxReply = 1 << 20

var errReply = errors.New("invalid or oversized Redis reply")
var errCommand = errors.New("Redis rejected command")

type Redis struct {
	address, username, password, db string
	tlsConfig                       *tls.Config
	timeout                         time.Duration
	slots                           chan struct{}
	mu                              sync.Mutex
	idle                            []net.Conn
	closed                          bool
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
	u, err := url.Parse(raw)
	if err != nil || timeout < 0 || !ValidRedisURL(u) {
		return nil, ErrInvalid
	}
	db := strings.TrimPrefix(u.Path, "/")
	if timeout == 0 {
		timeout = 50 * time.Millisecond
	}
	password, _ := u.User.Password()
	r := &Redis{address: u.Host, username: u.User.Username(), password: password, db: db, timeout: timeout, slots: make(chan struct{}, 8)}
	if u.Scheme == "rediss" {
		r.tlsConfig = &tls.Config{ServerName: u.Hostname(), MinVersion: tls.VersionTLS12}
	}
	if err = r.Ping(ctx); err != nil {
		return nil, errors.Join(err, r.Close())
	}
	return r, nil
}

func (r *Redis) connect(ctx context.Context) (net.Conn, error) {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil, ErrClosed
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
		return nil, err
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

func (r *Redis) command(parent context.Context, args ...string) (any, error) {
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
	c, err := r.connect(ctx)
	if err != nil {
		return nil, err
	}
	v, err := exchange(ctx, c, args...)
	r.mu.Lock()
	defer r.mu.Unlock()
	if err != nil || r.closed {
		return v, errors.Join(err, c.Close())
	}
	r.idle = append(r.idle, c)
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
	defer r.mu.Unlock()
	r.closed = true
	var err error
	for _, c := range r.idle {
		err = errors.Join(err, c.Close())
	}
	r.idle = nil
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
