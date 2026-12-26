package remediate

import (
	"bufio"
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
	"syscall"
	"time"

	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/event"
)

type BlockfileConfig struct {
	Path           string                              `json:"path"`
	Format         string                              `json:"format"`
	Tenant         string                              `json:"tenant"`
	Scope          enforce.Scope                       `json:"scope"`
	AllowDynamicIP bool                                `json:"allow_dynamic_ip"`
	Addresses      map[string]string                   `json:"addresses"`
	Validate       func(context.Context, string) error `json:"-"`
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

type geoEntry struct {
	ip      string
	expires time.Time
}

// Load only rows previously published by the geo adapter. References are
// matched to journal expirations before reuse, never to new live decisions.
func readGeo(path string) (map[string]geoEntry, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return nil, errConfig
	}
	result := map[string]geoEntry{}
	scan := bufio.NewScanner(f)
	for scan.Scan() {
		fields := strings.Fields(scan.Text())
		// Legacy static geo rows have no reference.
		if len(fields) == 5 && fields[3] == "expires" {
			continue
		}
		if len(fields) != 7 || fields[1] != "1;" || fields[2] != "#" || fields[3] != "ref" || fields[5] != "expires" || !event.ValidRef(fields[4]) {
			return nil, errConfig
		}
		addr, err := netip.ParseAddr(fields[0])
		if err != nil || addr.Zone() != "" {
			return nil, errConfig
		}
		exp, err := time.Parse(time.RFC3339Nano, fields[6])
		if err != nil || len(result) >= maxActions || result[fields[4]].ip != "" {
			return nil, errConfig
		}
		if exp.After(time.Now()) {
			result[fields[4]] = geoEntry{addr.Unmap().String(), exp}
		}
	}
	return result, scan.Err()
}

func blockfile(c BlockfileConfig, resolver *IPResolver, enabled bool) (*adapter, error) {
	if c.Path == "" || !event.ValidRef(c.Tenant) || c.Format != "map" && c.Format != "geo" && c.Format != "json" {
		return nil, errConfig
	}
	switch c.Scope {
	case enforce.Network, enforce.Session, enforce.HoneyKey, enforce.FingerprintNet:
	default:
		return nil, errConfig
	}
	if c.Format == "geo" && (c.Scope != enforce.Network || (len(c.Addresses) > 0 || !c.AllowDynamicIP) && !validAddresses(c.Addresses)) {
		return nil, errConfig
	}
	static := maps.Clone(c.Addresses)
	if !c.AllowDynamicIP {
		resolver = nil
	}
	var prior map[string]geoEntry
	if enabled && c.Format == "geo" && c.AllowDynamicIP {
		var err error
		prior, err = readGeo(c.Path)
		if err != nil {
			return nil, err
		}
	}
	c.Addresses = make(map[string]string)
	var mu sync.Mutex
	entries := map[string]time.Time{}
	return &adapter{name: "blockfile", reversible: true,
		// Seed the complete set before publishing any recovered operation.
		seed: func(r Receipt) error {
			// Preserve a matching row published just before a crash as
			// well as journal-confirmed rows. Never borrow it for a new block.
			old, found := prior[r.TargetRef]
			published := found && old.expires.Equal(r.ExpiresAt)
			if r.State == "pending" && !published {
				return nil
			}
			if c.Format == "geo" {
				if published {
					c.Addresses[r.TargetRef] = old.ip
				} else if raw := static[r.TargetRef]; raw != "" {
					c.Addresses[r.TargetRef] = raw
				} else {
					return errors.New("missing published geo address")
				}
			}
			entries[r.TargetRef] = r.ExpiresAt
			return nil
		},
		reconcile: func(ctx context.Context) error {
			prior = nil
			if len(entries) == 0 {
				return nil
			}
			return writeList(ctx, c, entries, true)
		},
		recoverable: func(r Receipt) bool { return c.Tenant == r.TenantRef && c.Scope == r.Scope },
		accepts: func(v enforce.DecisionRecord) bool {
			if c.Tenant != v.TenantRef || c.Scope != v.Scope {
				return false
			}
			if c.Format != "geo" {
				return true
			}
			_, ok := resolveIP(static, resolver, v.TenantRef, v.TargetRef)
			return ok
		}, execute: func(ctx context.Context, r *Receipt) error {
			mu.Lock()
			defer mu.Unlock()
			next := maps.Clone(entries)
			candidate := c
			candidate.Addresses = maps.Clone(c.Addresses)
			now := time.Now()
			for k, exp := range next {
				if !exp.After(now) {
					delete(next, k)
					delete(candidate.Addresses, k)
				}
			}
			if r.Operation == "revoke" {
				delete(next, r.TargetRef)
				delete(candidate.Addresses, r.TargetRef)
			} else if r.ExpiresAt.After(now) {
				if c.Format == "geo" && candidate.Addresses[r.TargetRef] == "" {
					ip, ok := resolveIP(static, resolver, r.TenantRef, r.TargetRef)
					if !ok {
						return errors.New("missing geo address")
					}
					candidate.Addresses[r.TargetRef] = ip.String()
				}
				next[r.TargetRef] = r.ExpiresAt
			}
			if err := writeList(ctx, candidate, next, false); err != nil {
				return err
			}
			entries = next
			c.Addresses = candidate.Addresses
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
				fmt.Fprintf(&buf, "%s 1; # ref %s expires %s\n", c.Addresses[ref], ref, next[ref].UTC().Format(time.RFC3339Nano))
				continue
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
