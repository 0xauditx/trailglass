package ingest

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"regexp"
	"strconv"
	"time"

	"github.com/0xauditx/trailglass/internal/event"
)

var ja4Value = regexp.MustCompile(`^[tqd][a-z0-9]{2}[di][0-9]{4}[a-zA-Z0-9]{2}_[a-f0-9]{12}_[a-f0-9]{12}$`)

// Cloudflare Logpush supports RFC3339 and integer Unix timestamps.
// Decode integers as text to preserve nanosecond precision.
func edgeTime(s string) (time.Time, error) {
	if n, err := strconv.ParseInt(s, 10, 64); err == nil && n > 0 {
		switch len(s) {
		case 10:
			return time.Unix(n, 0), nil
		case 13:
			return time.UnixMilli(n), nil
		case 16:
			return time.UnixMicro(n), nil
		case 19:
			return time.Unix(0, n), nil
		}
	}
	return time.Parse(time.RFC3339Nano, s)
}

func (g Gateway) CloudflareJSON(line []byte) (AccessRecord, error) {
	if len(line) > event.MaxBytes {
		return AccessRecord{}, event.ErrInvalid
	}
	d := json.NewDecoder(bytes.NewReader(line))
	if tok, err := d.Token(); err != nil || tok != json.Delim('{') {
		return AccessRecord{}, event.ErrInvalid
	}
	fields := make(map[string]string)
	for d.More() {
		tok, err := d.Token()
		key, ok := tok.(string)
		var raw json.RawMessage
		if err != nil || !ok || d.Decode(&raw) != nil {
			return AccessRecord{}, event.ErrInvalid
		}
		switch key {
		case "ClientIP", "ClientRequestMethod", "ClientRequestURI", "ClientRequestUserAgent", "RayID", "JA4", "EdgeResponseStatus", "EdgeStartTimestamp", "BotScore":
		default:
			continue
		}
		if _, dup := fields[key]; dup {
			return AccessRecord{}, event.ErrInvalid
		}
		var s string
		switch {
		case raw[0] == '"':
			if json.Unmarshal(raw, &s) != nil {
				return AccessRecord{}, event.ErrInvalid
			}
		case (key == "JA4" || key == "BotScore") && string(raw) == "null":
		case key == "EdgeResponseStatus" || key == "EdgeStartTimestamp" || key == "BotScore":
			s = string(raw)
		default:
			return AccessRecord{}, event.ErrInvalid
		}
		fields[key] = s
	}
	if _, err := d.Token(); err != nil || len(bytes.TrimSpace(line[d.InputOffset():])) > 0 {
		return AccessRecord{}, event.ErrInvalid
	}
	ip, err := netip.ParseAddr(fields["ClientIP"])
	if err != nil {
		return AccessRecord{}, event.ErrInvalid
	}
	at, err := edgeTime(fields["EdgeStartTimestamp"])
	if err != nil {
		return AccessRecord{}, event.ErrInvalid
	}
	status, err := strconv.Atoi(fields["EdgeResponseStatus"])
	if err != nil || len(fields["EdgeResponseStatus"]) != 3 || fields["RayID"] == "" {
		return AccessRecord{}, event.ErrInvalid
	}
	r, err := g.access(line, event.Event{Source: "cloudflare_json", EventID: fields["RayID"], EventTime: at, Method: fields["ClientRequestMethod"], Status: status}, ip, fields["ClientRequestURI"], fields["ClientRequestUserAgent"])
	if err != nil {
		return AccessRecord{}, err
	}
	if ja4 := fields["JA4"]; ja4 != "" {
		if !ja4Value.MatchString(ja4) {
			return AccessRecord{}, event.ErrInvalid
		}
		r.JA4 = ja4
	}
	if score := fields["BotScore"]; score != "" {
		n, err := strconv.Atoi(score)
		if err != nil || n < 0 || n > 100 {
			return AccessRecord{}, event.ErrInvalid
		}
		r.BotScore = &n
	}
	return r, nil
}

func (g Gateway) ParseCloudflareJSON(line []byte) (event.Event, error) {
	r, err := g.CloudflareJSON(line)
	return r.Event, err
}
