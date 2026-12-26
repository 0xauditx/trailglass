package remediate

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"time"

	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/event"
)

type IdentityConfig struct {
	Tenant      string `json:"tenant"`
	EndpointURL string `json:"endpoint_url"`
	SigningKey  string `json:"signing_key"`
}

func identity(c IdentityConfig, client *http.Client) (*adapter, error) {
	if !event.ValidRef(c.Tenant) || !endpoint(c.EndpointURL) || len(c.SigningKey) < 32 {
		return nil, errConfig
	}
	key := []byte(c.SigningKey)
	c.SigningKey = ""
	// Only the tenant's session scope can authorize irreversible revocation.
	// Apply the same boundary to admission, journal recovery and delivery.
	session := func(scope enforce.Scope, tenant string) bool {
		return scope == enforce.ScopeSession && tenant == c.Tenant
	}
	return &adapter{name: "identity", accepts: func(v enforce.DecisionRecord) bool { return session(v.Scope, v.TenantRef) },
		close: func() { clear(key) }, execute: func(ctx context.Context, r *Receipt) error {
			if !session(r.Scope, r.TenantRef) {
				return errConfig
			}
			r.Note = "Irreversible. Stateless JWTs require short TTL or introspection for immediate effect."
			now := time.Now().Unix()
			payload, _ := json.Marshal(map[string]any{
				"iss": "trailglass", "aud": c.Tenant, "iat": now, "jti": r.ActionID,
				"sub_id": map[string]string{"format": "opaque", "id": r.TargetRef},
				"events": map[string]any{"https://schemas.openid.net/secevent/caep/event-type/session-revoked": map[string]any{
					"event_timestamp": now, "initiating_entity": "policy", "reason_admin": map[string]string{"en": "Trailglass session containment"},
				}},
			})
			mac := hmac.New(sha256.New, key)
			mac.Write(payload)
			return request(ctx, client, "POST", c.EndpointURL, payload, http.Header{"X-Trailglass-Signature": {"sha256=" + hex.EncodeToString(mac.Sum(nil))}, "Idempotency-Key": {r.ActionID}}, nil)
		}}, nil
}
