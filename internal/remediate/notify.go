package remediate

import (
	"context"
	"encoding/json"
	"net/http"
	"sync"
	"time"

	"github.com/0xauditx/trailglass/internal/config"
	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/evidence"
)

type NotifyConfig struct {
	Kind      string          `json:"kind"`
	URL       string          `json:"url"`
	Window    config.Duration `json:"window"`
	Burst     int             `json:"burst"`
	PerSecond float64         `json:"per_second"`
}

func notifier(c NotifyConfig, client *http.Client) (*adapter, error) {
	if c.Kind == "lark" {
		c.Kind = "feishu"
	}
	if (c.Kind != "feishu" && c.Kind != "slack" && c.Kind != "generic") || !endpoint(c.URL) || c.Burst < 0 || c.Burst > 1024 || c.PerSecond < 0 || c.PerSecond > 1024 || c.Window < 0 {
		return nil, errConfig
	}
	if c.Burst == 0 {
		c.Burst = 10
	}
	if c.PerSecond == 0 {
		c.PerSecond = 2
	}
	if c.Window == 0 {
		c.Window = config.Duration(time.Minute)
	}
	var mu sync.Mutex
	tokens, last := float64(c.Burst), time.Now()
	seen := map[string]time.Time{}
	admit := func(key string) string {
		mu.Lock()
		defer mu.Unlock()
		now := time.Now()
		if now.Before(seen[key]) {
			return "deduplicated"
		}
		tokens = min(float64(c.Burst), tokens+now.Sub(last).Seconds()*c.PerSecond)
		last = now
		if tokens < 1 {
			return "rate limited"
		}
		if len(seen) >= 4096 {
			for k, exp := range seen {
				if !exp.After(now) {
					delete(seen, k)
				}
			}
			if len(seen) >= 4096 {
				return "deduplication capacity"
			}
		}
		seen[key] = now.Add(c.Window.Std())
		tokens--
		return ""
	}
	return &adapter{name: c.Kind, accepts: func(enforce.DecisionRecord) bool { return true }, execute: func(ctx context.Context, r *Receipt) error {
		key := evidence.ID(r.TenantRef, r.TargetRef, r.DetectorID)
		if note := admit(key); note != "" {
			r.State = "canceled"
			r.Note = note
			return nil
		}
		// Construct from a closed vocabulary and a digest. No external text,
		// request metadata, or raw tenant/target values enter notifications.
		detector := "policy"
		switch r.DetectorID {
		case "D01", "D02", "D03", "D04", "D05", "D06", "D07":
			detector = r.DetectorID
		}
		text := "Trailglass BLOCK · " + detector + " · " + string(r.Scope) + " · " + key[:16]
		var payload any
		switch c.Kind {
		case "slack":
			payload = map[string]string{"text": text}
		case "feishu":
			payload = map[string]any{"msg_type": "text", "content": map[string]string{"text": text}}
		default:
			payload = map[string]string{"action": "block", "detector": detector, "scope": string(r.Scope), "reference": key}
		}
		b, _ := json.Marshal(payload)
		return request(ctx, client, "POST", c.URL, b, nil, nil)
	}}, nil
}
