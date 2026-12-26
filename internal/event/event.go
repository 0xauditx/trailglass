// Package event defines the privacy boundary for normalized telemetry.
// Producers must pseudonymize identifiers before ingestion. A bare opaque
// secret cannot be distinguished from a pseudonym by syntax alone.
package event

import (
	"bytes"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"time"
)

const MaxBytes = 16384
const (
	Request   = "http_access"
	Tripwire  = "tripwire_observed"
	Issued    = "marker_issued"
	Observed  = "marker_observed"
	Violation = "policy_violation"
	Intel     = "intel_match"
)

type Event struct {
	SchemaVersion   string     `json:"schema_version"`
	EventID         string     `json:"event_id"`
	TenantRef       string     `json:"tenant_ref"`
	EventTime       time.Time  `json:"event_time"`
	ObservedAt      time.Time  `json:"observed_at"`
	Sequence        uint64     `json:"sequence"`
	Source          string     `json:"source"`
	Kind            string     `json:"kind"`
	TrustLevel      string     `json:"trust_level"`
	ActorRef        string     `json:"actor_ref,omitempty"`
	SessionRef      string     `json:"session_ref,omitempty"`
	NetworkRef      string     `json:"network_ref,omitempty"`
	RouteGroup      string     `json:"route_group,omitempty"`
	Method          string     `json:"method,omitempty"`
	Status          int        `json:"status,omitempty"`
	MarkerRef       string     `json:"marker_ref,omitempty"`
	MarkerExpiresAt *time.Time `json:"marker_expires_at,omitempty"`
	PolicyRef       string     `json:"policy_ref,omitempty"`
	IndicatorRef    string     `json:"indicator_ref,omitempty"`
	WorkloadClass   string     `json:"workload_class,omitempty"`
	// Live behavioral correlation only. Never accept this field from replay JSON.
	CredentialRef string `json:"-"`
}

var (
	ErrInvalid = errors.New("invalid canonical event")
	id         = regexp.MustCompile(`^[A-Za-z0-9_-]{1,96}$`)
	sensitive  = regexp.MustCompile(`(?i)^(authorization|proxy[-_]?authorization|set[-_]?cookie|cookie|bearer|basic|token[-_]|password|passwd|x[-_]?api[-_]?key|api[-_]?key|access[-_]?token|refresh[-_]?token|secret|sk[-_]|gh[pousr]_|github_pat_|AKIA[A-Z0-9]{16})`)
	utc        = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?Z$`)
)

func ValidRef(v string) bool       { return id.MatchString(v) && !sensitive.MatchString(v) }
func (e Event) Trusted() bool      { return e.TrustLevel == "trusted" || e.TrustLevel == "verified" }
func Millis(t time.Time) time.Time { return t.UTC().Truncate(time.Millisecond) }
func validTime(t time.Time) bool {
	return !Millis(t).IsZero() && t.Year() >= 1 && t.Year() <= 9999 && t.Location() == time.UTC
}

// Normalize validates directly constructed events too. No pointer to the
// caller's timestamp is retained.
func (e Event) Normalize() (Event, error) {
	if e.SchemaVersion != "1.0" || !validTime(e.EventTime) || !validTime(e.ObservedAt) || (!e.Trusted() && e.TrustLevel != "untrusted" && e.TrustLevel != "observed") {
		return Event{}, ErrInvalid
	}
	for _, v := range []string{e.EventID, e.TenantRef, e.Source} {
		if !ValidRef(v) {
			return Event{}, ErrInvalid
		}
	}
	for _, v := range []string{e.ActorRef, e.SessionRef, e.CredentialRef, e.NetworkRef, e.RouteGroup, e.MarkerRef, e.PolicyRef, e.IndicatorRef, e.WorkloadClass} {
		if v != "" && !ValidRef(v) {
			return Event{}, ErrInvalid
		}
	}
	switch e.Method {
	case "", "GET", "POST", "HEAD", "PUT", "PATCH", "DELETE", "OPTIONS", "CONNECT", "TRACE":
	default:
		return Event{}, ErrInvalid
	}
	if e.Status != 0 && (e.Status < 100 || e.Status > 599) {
		return Event{}, ErrInvalid
	}
	e.EventTime = Millis(e.EventTime)
	e.ObservedAt = Millis(e.ObservedAt)
	if e.MarkerExpiresAt != nil {
		x := Millis(*e.MarkerExpiresAt)
		if !validTime(*e.MarkerExpiresAt) || !x.After(e.EventTime) {
			return Event{}, ErrInvalid
		}
		e.MarkerExpiresAt = &x
	}
	switch e.Kind {
	case Request:
		if e.RouteGroup == "" || e.Method == "" || e.Status == 0 {
			return Event{}, ErrInvalid
		}
	case Tripwire:
		// A direct observation needs no HTTP fields.
	case Issued:
		if e.SessionRef == "" || e.MarkerRef == "" || e.MarkerExpiresAt == nil {
			return Event{}, ErrInvalid
		}
	case Observed:
		if e.MarkerRef == "" {
			return Event{}, ErrInvalid
		}
	case Violation:
		if e.PolicyRef == "" {
			return Event{}, ErrInvalid
		}
	case Intel:
		if e.IndicatorRef == "" {
			return Event{}, ErrInvalid
		}
	default:
		return Event{}, ErrInvalid
	}
	return e, nil
}

// ParseEvent accepts one object. Check exact field spelling and duplicates
// separately because encoding/json folds case and accepts duplicate keys.
func ParseEvent(data []byte) (Event, error) {
	if len(data) > MaxBytes {
		return Event{}, ErrInvalid
	}
	var e Event
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if d.Decode(&e) != nil || len(bytes.Trim(data[d.InputOffset():], " \n\r\t")) != 0 {
		return Event{}, ErrInvalid
	}
	d = json.NewDecoder(bytes.NewReader(data))
	if tok, err := d.Token(); err != nil || tok != json.Delim('{') {
		return Event{}, ErrInvalid
	}
	seen := map[string]bool{}
	for d.More() {
		tok, err := d.Token()
		k, ok := tok.(string)
		if err != nil || !ok || seen[k] || strings.Trim(k, "abcdefghijklmnopqrstuvwxyz0123456789_") != "" {
			return Event{}, ErrInvalid
		}
		seen[k] = true
		v, err := d.Token()
		if err != nil || v == nil || v == "" || k == "status" && e.Status == 0 {
			return Event{}, ErrInvalid
		}
		if k == "event_time" || k == "observed_at" || k == "marker_expires_at" {
			s, ok := v.(string)
			if !ok || !utc.MatchString(s) {
				return Event{}, ErrInvalid
			}
		}
	}
	if !seen["sequence"] {
		return Event{}, ErrInvalid
	}
	return e.Normalize()
}
