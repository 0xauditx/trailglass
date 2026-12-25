// Package config loads a bounded local JSON document. Durations use Go strings.
// Defaults apply only to omitted fields.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"strings"
	"time"
	"unicode"

	"github.com/0xauditx/trailglass/internal/event"
)

// Duration is a positive, whole-millisecond Go duration.
type Duration time.Duration

func (d Duration) Std() time.Duration { return time.Duration(d) }

func (d Duration) valid() bool {
	return d.Std() >= time.Millisecond && d.Std() <= 24*time.Hour && d.Std()%time.Millisecond == 0
}

func (d Duration) MarshalJSON() ([]byte, error) {
	if !d.valid() {
		return nil, ErrInvalid
	}
	value := d.Std().String()
	if strings.HasSuffix(value, "m0s") {
		value = strings.TrimSuffix(value, "0s")
	}
	return json.Marshal(value)
}

func (d *Duration) UnmarshalJSON(data []byte) error {
	var value string
	if err := json.Unmarshal(data, &value); err != nil || value == "" {
		return ErrInvalid
	}
	t, err := time.ParseDuration(value)
	if err != nil || !Duration(t).valid() {
		return ErrInvalid
	}
	*d = Duration(t)
	return nil
}

type Config struct {
	MaxAuditRecords     int         `json:"max_audit_records"`
	MaxActiveActors     int         `json:"max_active_actors"`
	MaxActiveSessions   int         `json:"max_active_sessions"`
	MaxEventsPerActor   int         `json:"max_events_per_actor"`
	MaxEdgesPerSession  int         `json:"max_edges_per_session"`
	MaxActiveMarkers    int         `json:"max_active_markers"`
	MaxDedupIDs         int         `json:"max_dedup_ids"`
	MaxPendingMarkerObs int         `json:"max_pending_marker_obs"`
	MaxTenantShare      float64     `json:"max_tenant_share"`
	ActorTTL            Duration    `json:"actor_ttl"`
	SessionTTL          Duration    `json:"session_ttl"`
	EventMaxBytes       int         `json:"event_max_bytes"`
	D01                 Progression `json:"d01"`
	D02                 Marker      `json:"d02"`
	D03                 Tripwire    `json:"d03"`
	D04                 Intel       `json:"d04"`
	PolicyVersion       string      `json:"policy_version"`
	PlanTTL             Duration    `json:"plan_ttl"`
}

type Progression struct {
	DistinctGroups    int      `json:"distinct_groups"`
	Window            Duration `json:"window"`
	ErrorCount        int      `json:"error_count"`
	MinNonRetryGroups int      `json:"min_non_retry_groups"`
}

type Marker struct {
	Lifetime                  Duration `json:"lifetime"`
	ObservationWindow         Duration `json:"observation_window"`
	AllowedAdditionalSessions int      `json:"allowed_additional_sessions"`
	MaxRetainedObs            int      `json:"max_retained_obs"`
	AllowedIngestionLateness  Duration `json:"allowed_ingestion_lateness"`
}

type Tripwire struct {
	Routes []string `json:"routes"`
}

type Intel struct {
	Indicators []Indicator `json:"indicators"`
}

type Indicator struct {
	IndicatorID string    `json:"indicator_id"`
	SourceTitle string    `json:"source_title"`
	SourceURL   string    `json:"source_url"`
	PublishedAt time.Time `json:"published_at"`
	ExpiresAt   time.Time `json:"expires_at"`
	Confidence  float64   `json:"confidence"`
	License     string    `json:"license"`
}

func Default() Config {
	return Config{
		MaxActiveActors: 65536, MaxActiveSessions: 65536, MaxActiveMarkers: 65536,
		MaxEventsPerActor: 16, MaxEdgesPerSession: 8, MaxDedupIDs: 131072,
		MaxAuditRecords: 8192, MaxPendingMarkerObs: 8192, MaxTenantShare: .5, EventMaxBytes: event.MaxBytes,
		ActorTTL: Duration(30 * time.Minute), SessionTTL: Duration(30 * time.Minute),
		D01: Progression{DistinctGroups: 3, Window: Duration(2 * time.Minute), ErrorCount: 2, MinNonRetryGroups: 3},
		D02: Marker{
			Lifetime: Duration(15 * time.Minute), ObservationWindow: Duration(time.Minute),
			AllowedAdditionalSessions: 1, MaxRetainedObs: 8, AllowedIngestionLateness: Duration(10 * time.Second),
		},
		D03: Tripwire{Routes: []string{}}, D04: Intel{Indicators: []Indicator{}},
		PolicyVersion: "v1", PlanTTL: Duration(15 * time.Minute),
	}
}

var ErrInvalid = errors.New("invalid configuration")

func Load(r io.Reader) (Config, error) {
	const limit = 1 << 20
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return Config{}, err
	}
	if len(b) > limit || !unique(json.NewDecoder(bytes.NewReader(b)), 0) {
		return Config{}, ErrInvalid
	}
	c := Default()
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(&c) != nil || len(bytes.Trim(b[d.InputOffset():], " \n\r\t")) > 0 || c.Validate() != nil {
		return Config{}, ErrInvalid
	}
	return c, nil
}

// Null must not silently preserve a default. Duplicate fields are ambiguous.
func unique(d *json.Decoder, depth int) bool {
	if depth > 8 {
		return false
	}
	t, err := d.Token()
	if err != nil || t == nil {
		return false
	}
	if t != json.Delim('{') && t != json.Delim('[') {
		return true
	}
	keys := map[string]bool{}
	for d.More() {
		if t == json.Delim('{') {
			tok, err := d.Token()
			k, ok := tok.(string)
			if err != nil || !ok || keys[k] || strings.Trim(k, "abcdefghijklmnopqrstuvwxyz0123456789_") != "" {
				return false
			}
			keys[k] = true
		}
		if !unique(d, depth+1) {
			return false
		}
	}
	_, err = d.Token()
	return err == nil
}

func (c Config) Validate() error {
	for _, n := range []int{c.MaxAuditRecords, c.MaxActiveActors, c.MaxActiveSessions, c.MaxActiveMarkers, c.MaxDedupIDs, c.MaxPendingMarkerObs} {
		if n < 1 || n > 1<<20 {
			return ErrInvalid
		}
	}
	if !(c.MaxTenantShare > 0 && c.MaxTenantShare <= 1) ||
		c.MaxEventsPerActor < 1 ||
		c.MaxEventsPerActor > 256 ||
		c.MaxEdgesPerSession < 1 ||
		c.MaxEdgesPerSession > 128 ||
		c.EventMaxBytes < 1 ||
		c.EventMaxBytes > event.MaxBytes ||
		!event.ValidRef(c.PolicyVersion) {
		return ErrInvalid
	}
	p, m := c.D01, c.D02
	for _, t := range []Duration{c.ActorTTL, c.SessionTTL, p.Window, m.Lifetime, m.ObservationWindow, m.AllowedIngestionLateness, c.PlanTTL} {
		if !t.valid() {
			return ErrInvalid
		}
	}
	if p.DistinctGroups < 3 ||
		p.DistinctGroups > c.MaxEventsPerActor ||
		p.MinNonRetryGroups < 2 ||
		p.MinNonRetryGroups > p.DistinctGroups ||
		p.ErrorCount < 1 ||
		p.ErrorCount > c.MaxEventsPerActor ||
		p.Window > c.SessionTTL {
		return ErrInvalid
	}
	if m.ObservationWindow > m.Lifetime ||
		m.AllowedIngestionLateness > m.Lifetime ||
		m.AllowedAdditionalSessions < 1 ||
		m.MaxRetainedObs < m.AllowedAdditionalSessions ||
		m.MaxRetainedObs > 128 {
		return ErrInvalid
	}
	if len(c.D03.Routes) > 4096 || len(c.D04.Indicators) > 4096 {
		return ErrInvalid
	}
	routes := map[string]bool{}
	for _, r := range c.D03.Routes {
		if !event.ValidRef(r) || routes[r] {
			return ErrInvalid
		}
		routes[r] = true
	}
	ids := map[string]bool{}
	for _, i := range c.D04.Indicators {
		u, err := url.Parse(i.SourceURL)
		if err != nil ||
			u.Scheme != "https" ||
			u.Hostname() == "" ||
			u.User != nil ||
			u.RawQuery != "" ||
			u.Fragment != "" ||
			len(i.SourceURL) > 2048 ||
			!event.ValidRef(i.IndicatorID) ||
			ids[i.IndicatorID] ||
			!(i.Confidence > 0 && i.Confidence <= 1) ||
			i.PublishedAt.IsZero() ||
			!i.ExpiresAt.After(i.PublishedAt) ||
			i.PublishedAt.Location() != time.UTC ||
			i.ExpiresAt.Location() != time.UTC {
			return ErrInvalid
		}
		for _, s := range []string{i.SourceTitle, i.License} {
			if strings.TrimSpace(s) == "" || len(s) > 256 || strings.IndexFunc(s, unicode.IsControl) >= 0 {
				return ErrInvalid
			}
		}
		ids[i.IndicatorID] = true
	}
	return nil
}
