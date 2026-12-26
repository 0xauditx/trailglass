package ingest

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/netip"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/0xauditx/trailglass/internal/event"
)

type Gateway struct {
	Tenant  string
	Key     []byte
	Trusted bool
}

// NetworkRef uses the same pseudonym for live traffic and imported logs.
func (g Gateway) NetworkRef(ip netip.Addr) string {
	if !ip.IsValid() || len(g.Key) < 32 || !event.ValidRef(g.Tenant) {
		return ""
	}
	mac := hmac.New(sha256.New, g.Key)
	mac.Write([]byte("network\x00" + g.Tenant + "\x00" + ip.Unmap().WithZone("").String()))
	return "net_" + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (g Gateway) ParseNginxLog(b []byte) (event.Event, error) {
	return g.parse(b, "nginx", "time_iso8601", "request_method", "uri", "status", "remote_addr")
}

// Decode exact keys only. Never pass through arbitrary headers or URLs.
func (g Gateway) parse(b []byte, source, stamp, method, uri, status, remote string) (event.Event, error) {
	invalid := event.ErrInvalid
	if len(b) > event.MaxBytes || len(g.Key) < 32 || !event.ValidRef(g.Tenant) {
		return event.Event{}, invalid
	}
	d := json.NewDecoder(bytes.NewReader(b))
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return event.Event{}, invalid
	}
	fields := map[string]string{}
	for d.More() {
		t, err := d.Token()
		k, ok := t.(string)
		var raw json.RawMessage
		if err != nil || !ok || d.Decode(&raw) != nil {
			return event.Event{}, invalid
		}
		switch k {
		case stamp, method, uri, status, remote, "request_id", "x_session_ref", "x_actor_ref", "x_workload_class":
		case "x_marker_ref", "x_tripwire":
			if !g.Trusted {
				continue
			}
		default:
			continue
		}
		if _, exists := fields[k]; exists {
			return event.Event{}, invalid
		}
		var val string
		if k == status && raw[0] != '"' || k == "x_tripwire" && (string(raw) == "true" || string(raw) == "false") {
			val = string(raw)
		} else if json.Unmarshal(raw, &val) != nil {
			return event.Event{}, invalid
		}
		if val == "-" {
			val = ""
		}
		fields[k] = val
	}
	if _, err := d.Token(); err != nil || len(bytes.TrimSpace(b[d.InputOffset():])) != 0 {
		return event.Event{}, invalid
	}
	at, err := time.Parse(time.RFC3339Nano, fields[stamp])
	if err != nil {
		return event.Event{}, invalid
	}
	ip, err := netip.ParseAddr(fields[remote])
	if err != nil {
		ap, e := netip.ParseAddrPort(fields[remote])
		if e != nil {
			return event.Event{}, invalid
		}
		ip = ap.Addr()
	}
	code, err := strconv.Atoi(fields[status])
	if err != nil || code < 100 || code > 599 || len(fields[status]) != 3 {
		return event.Event{}, invalid
	}
	route := Route(fields[uri], fields[method])
	if route == "" || fields[method] == "" {
		return event.Event{}, invalid
	}
	v := event.Event{SchemaVersion: "1.0", EventID: fields["request_id"], TenantRef: g.Tenant, Source: source, TrustLevel: "observed",
		EventTime: at.UTC(), ObservedAt: at.UTC(), Method: fields[method], Status: code, RouteGroup: route, Kind: event.Request,
		SessionRef: fields["x_session_ref"], ActorRef: fields["x_actor_ref"], WorkloadClass: fields["x_workload_class"],
		NetworkRef: g.NetworkRef(ip)}
	if g.Trusted {
		v.MarkerRef = fields["x_marker_ref"]
		if v.MarkerRef != "" {
			v.Kind = event.Observed
		}
		switch fields["x_tripwire"] {
		case "", "0", "false":
		case "true", "1":
			v.Kind = event.Tripwire
		default:
			name := fields["x_tripwire"]
			if !strings.HasPrefix(name, "tripwire_") || !event.ValidRef(name) {
				return event.Event{}, invalid
			}
			v.Kind, v.RouteGroup = event.Tripwire, name
		}
	}
	return v.Normalize()
}

func Route(raw, method string) string {
	if i := strings.IndexAny(raw, "?#"); i >= 0 {
		raw = raw[:i]
	}
	p, err := url.PathUnescape(raw)
	if err != nil || !strings.HasPrefix(p, "/") || strings.ContainsAny(p, "\x00\r\n\\") {
		return ""
	}
	first, rest, _ := strings.Cut(strings.TrimPrefix(path.Clean(strings.ToLower(p)), "/"), "/")
	switch first {
	case "discovery", ".well-known", "robots.txt", "sitemap.xml":
		return "discovery"
	case "metadata", "meta":
		return "metadata"
	case "config", "configuration":
		return "config"
	case "admin", "administrator":
		return "admin"
	case "sensitive", "private":
		return "sensitive"
	case "auth", "login", "oauth", "oauth2":
		return "auth"
	case "privilege", "privilege_boundary", "privilege-boundary", "permissions":
		return "privilege_boundary"
	case "tripwire":
		first, _, _ = strings.Cut(rest, "/")
		return tripwire(first)
	case "api":
		if method == "GET" || method == "HEAD" || method == "OPTIONS" {
			return "api_read"
		}
		return "api_write"
	case "static", "assets", "favicon.ico":
		return "static"
	case "health", "healthz", "readyz", "livez", "metrics":
		return "health"
	}
	if name, ok := strings.CutPrefix(first, "tripwire_"); ok {
		return tripwire(name)
	}
	return "other"
}

func tripwire(name string) string {
	switch name {
	case "admin", "config", "metadata", "auth", "sensitive", "discovery", "api", "privilege_boundary":
		return "tripwire_" + name
	}
	return "tripwire_other"
}
