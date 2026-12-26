package remediate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/event"
)

type BlockfileConfig struct {
	Path      string                              `json:"path"`
	Format    string                              `json:"format"`
	Tenant    string                              `json:"tenant"`
	Scope     enforce.Scope                       `json:"scope"`
	Addresses map[string]string                   `json:"addresses"`
	Validate  func(context.Context, string) error `json:"-"`
}

func validAddresses(m map[string]string) bool {
	seen := map[netip.Addr]bool{}
	for ref, raw := range m {
		ip, err := netip.ParseAddr(raw)
		if err != nil || ip.Zone() != "" || !event.ValidRef(ref) || seen[ip.Unmap()] {
			return false
		}
		seen[ip.Unmap()] = true
	}
	return len(m) > 0
}

func blockfile(c BlockfileConfig) (*adapter, error) {
	if c.Path == "" || !event.ValidRef(c.Tenant) || c.Format != "map" && c.Format != "geo" && c.Format != "json" {
		return nil, errConfig
	}
	switch c.Scope {
	case enforce.Network, enforce.Session, enforce.HoneyKey, enforce.FingerprintNet:
	default:
		return nil, errConfig
	}
	if c.Format == "geo" && (c.Scope != enforce.Network || !validAddresses(c.Addresses)) {
		return nil, errConfig
	}
	c.Addresses = maps.Clone(c.Addresses)
	var mu sync.Mutex
	entries := map[string]time.Time{}
	return &adapter{name: "blockfile", reversible: true,
		// Seed the complete set before publishing any recovered operation.
		seed:      func(r Receipt) { entries[r.TargetRef] = r.ExpiresAt },
		reconcile: func(ctx context.Context) error { return writeList(ctx, c, entries, true) },
		accepts: func(v enforce.DecisionRecord) bool {
			return c.Tenant == v.TenantRef && c.Scope == v.Scope && (c.Format != "geo" || c.Addresses[v.TargetRef] != "")
		}, execute: func(ctx context.Context, r *Receipt) error {
			mu.Lock()
			defer mu.Unlock()
			next := maps.Clone(entries)
			now := time.Now()
			for k, exp := range next {
				if !exp.After(now) {
					delete(next, k)
				}
			}
			if r.Operation == "revoke" {
				delete(next, r.TargetRef)
			} else if r.ExpiresAt.After(now) {
				next[r.TargetRef] = r.ExpiresAt
			}
			if err := writeList(ctx, c, next, false); err != nil {
				return err
			}
			entries = next
			return nil
		}}, nil
}

func writeList(ctx context.Context, c BlockfileConfig, next map[string]time.Time, reconcile bool) error {
	var buf bytes.Buffer
	if c.Format == "json" {
		if err := json.NewEncoder(&buf).Encode(next); err != nil {
			return err
		}
	} else {
		for _, ref := range slices.Sorted(maps.Keys(next)) {
			key := ref
			if c.Format == "geo" {
				key = c.Addresses[ref]
			} else if slices.Contains([]string{"default", "include", "hostnames", "volatile"}, strings.ToLower(ref)) {
				key = "\\" + ref
			}
			fmt.Fprintf(&buf, "%s 1; # expires %s\n", key, next[ref].UTC().Format(time.RFC3339Nano))
		}
	}
	if reconcile {
		if st, err := os.Lstat(c.Path); err == nil && st.Mode().IsRegular() && st.Size() == int64(buf.Len()) {
			prior, err := os.ReadFile(c.Path)
			if err != nil {
				return err
			}
			if bytes.Equal(prior, buf.Bytes()) {
				return nil
			}
		}
	}
	if err := publish(ctx, c, buf.Bytes()); err != nil {
		return errors.New("blockfile publish or validation failed")
	}
	return nil
}

// Validate the fully written candidate before replacing the last good file.
func publish(ctx context.Context, c BlockfileConfig, data []byte) (err error) {
	dir := filepath.Dir(c.Path)
	f, err := os.CreateTemp(dir, ".trailglass-*")
	if err != nil {
		return err
	}
	name := f.Name()
	defer func() {
		if err != nil {
			err = errors.Join(err, os.Remove(name))
		}
	}()
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	if c.Validate != nil {
		if err = c.Validate(ctx, name); err != nil {
			return err
		}
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	return os.Rename(name, c.Path)
}
