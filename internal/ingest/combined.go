package ingest

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/0xauditx/trailglass/internal/event"
	"github.com/0xauditx/trailglass/internal/fingerprint"
	"github.com/0xauditx/trailglass/internal/live"
)

// AccessRecord keeps optional observations outside the canonical JSON schema.
// A route template can contain unrecognized path segments. Keep it local.
type AccessRecord struct {
	event.Event
	RouteTemplate string `json:"-"`
	TargetStatus  int    `json:"-"`
	TLSCipher     string `json:"-"`
	TLSProtocol   string `json:"-"`
	JA4           string `json:"-"`
	BotScore      *int   `json:"-"`
}

func (g Gateway) access(line []byte, e event.Event, ip netip.Addr, uri, ua string) (AccessRecord, error) {
	e.NetworkRef = g.NetworkRef(ip)
	if e.NetworkRef == "" {
		return AccessRecord{}, event.ErrInvalid
	}
	if i := strings.IndexAny(uri, "?#"); i >= 0 {
		uri = uri[:i]
	}
	if !strings.HasPrefix(uri, "/") {
		// ALB writes an absolute request target. Discard its authority.
		u, err := url.ParseRequestURI(uri)
		if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
			return AccessRecord{}, event.ErrInvalid
		}
		uri = u.EscapedPath()
		if uri == "" {
			uri = "/"
		}
	}
	e.RouteGroup = Route(uri, e.Method)
	e.TenantRef, e.SchemaVersion = g.Tenant, "1.0"
	e.EventTime = e.EventTime.UTC()
	e.ObservedAt = e.EventTime
	e.Kind, e.TrustLevel = event.Request, "observed"
	// A UA class conveys no authentication or authorization.
	e.WorkloadClass = fingerprint.ClassifyUA(ua)
	if e.EventID == "" {
		// Combined and ALB have no required request ID. Use a keyed digest
		// so distinct records in the same second do not collapse on replay.
		mac := hmac.New(sha256.New, g.Key)
		mac.Write([]byte("access\x00" + g.Tenant + "\x00" + e.Source + "\x00"))
		mac.Write(line)
		e.EventID = "log_" + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	}
	e, err := e.Normalize()
	if err != nil {
		return AccessRecord{}, err
	}
	decoded, err := url.PathUnescape(uri)
	if err != nil {
		return AccessRecord{}, event.ErrInvalid
	}
	template, _ := live.NormalizePathTemplate(decoded)
	return AccessRecord{Event: e, RouteTemplate: template}, nil
}

const requestField = `"([A-Z]+) ([^"\s]+) HTTP/[0-9]+(?:\.[0-9]+)?"`
const quotedField = `"(?:[^"\\\r\n]|\\[^\r\n])*"`

var combinedLine = regexp.MustCompile(`^(\S+) - \S+ \[([^\]\r\n]+)\] ` + requestField + ` ([1-5][0-9]{2}) (?:[0-9]+|-) ` + quotedField + ` (` + quotedField + `)\s*$`)

func (g Gateway) NginxCombined(line []byte) (AccessRecord, error) {
	if len(line) > event.MaxBytes {
		return AccessRecord{}, event.ErrInvalid
	}
	m := combinedLine.FindStringSubmatch(string(line))
	if m == nil {
		return AccessRecord{}, event.ErrInvalid
	}
	ip, err := netip.ParseAddr(m[1])
	if err != nil {
		return AccessRecord{}, event.ErrInvalid
	}
	at, err := time.Parse("02/Jan/2006:15:04:05 -0700", m[2])
	if err != nil {
		return AccessRecord{}, event.ErrInvalid
	}
	status, _ := strconv.Atoi(m[5]) // three decimal digits by construction
	return g.access(line, event.Event{Source: "nginx_combined", EventTime: at, Method: strings.Clone(m[3]), Status: status}, ip, m[4], m[6][1:len(m[6])-1])
}

func (g Gateway) ParseNginxCombined(line []byte) (event.Event, error) {
	r, err := g.NginxCombined(line)
	return r.Event, err
}
