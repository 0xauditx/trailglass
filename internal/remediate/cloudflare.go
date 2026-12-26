package remediate

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/event"
)

type CloudflareConfig struct {
	BaseURL        string            `json:"base_url"`
	Tenant         string            `json:"tenant"`
	AccountID      string            `json:"account_id"`
	ListID         string            `json:"list_id"`
	APIToken       string            `json:"api_token"`
	AllowDynamicIP bool              `json:"allow_dynamic_ip"`
	Addresses      map[string]string `json:"addresses"`
}

type listItem struct {
	ID      string `json:"id"`
	IP      string `json:"ip"`
	Comment string `json:"comment"`
}

type cfResponse[T any] struct {
	Success    bool `json:"success"`
	Result     T    `json:"result"`
	ResultInfo struct {
		Cursors struct {
			After string `json:"after"`
		} `json:"cursors"`
	} `json:"result_info"`
}

type listOperation struct {
	OperationID string `json:"operation_id"`
	Status      string `json:"status"`
}

func cloudflare(c CloudflareConfig, client *http.Client, resolver *IPResolver, checkpoint func(Receipt) error) (*adapter, error) {
	if c.BaseURL == "" {
		c.BaseURL = "https://api.cloudflare.com/client/v4"
	}
	dynamic := c.AllowDynamicIP || resolver != nil
	if !endpoint(c.BaseURL) || strings.Contains(c.BaseURL, "?") || !event.ValidRef(c.Tenant) || !event.ValidRef(c.AccountID) || !event.ValidRef(c.ListID) || c.APIToken == "" || (len(c.Addresses) > 0 || !dynamic) && !validAddresses(c.Addresses) {
		return nil, errConfig
	}
	lists := strings.TrimRight(c.BaseURL, "/") + "/accounts/" + c.AccountID + "/rules/lists/"
	items := lists + c.ListID + "/items"
	token := []byte(c.APIToken)
	c.APIToken = ""
	c.Addresses = maps.Clone(c.Addresses)
	// Cloudflare accepts only one outstanding bulk operation per list.
	var mu sync.Mutex
	return &adapter{name: "cloudflare", reversible: true, close: func() { clear(token) },
		accepts: func(v enforce.DecisionRecord) bool {
			if v.Scope != enforce.Network || v.TenantRef != c.Tenant {
				return false
			}
			_, ok := resolveIP(c.Addresses, resolver, v.TenantRef, v.TargetRef)
			return ok
		},
		recoverable: func(r Receipt) bool {
			return r.Scope == enforce.Network && r.TenantRef == c.Tenant && (r.ItemID == "" || event.ValidRef(r.ItemID)) && (r.OperationID == "" || event.ValidRef(r.OperationID))
		},
		execute: func(ctx context.Context, r *Receipt) error {
			mu.Lock()
			defer mu.Unlock()
			headers := http.Header{"Authorization": {"Bearer " + string(token)}}
			tag := "trailglass:" + r.ActionID
			var ip netip.Addr
			revoke := r.Operation == "revoke"
			if !revoke && r.ItemID != "" {
				return nil
			}
			if r.OperationID == "" {
				method := "POST"
				var payload any
				if revoke {
					// The ID was confirmed against the ownership tag before journaling.
					if r.ItemID == "" {
						id, err := ownedItem(ctx, client, items, headers, tag, ip)
						if err != nil || id == "" {
							return err
						}
						r.ItemID = id
					}
					method = "DELETE"
					payload = map[string]any{"items": []map[string]string{{"id": r.ItemID}}}
				} else {
					if r.Attempts == 1 {
						var ok bool
						ip, ok = resolveIP(c.Addresses, resolver, r.TenantRef, r.TargetRef)
						if !ok {
							return errors.New("network reference expired")
						}
					}
					id, err := ownedItem(ctx, client, items, headers, tag, ip)
					if err != nil {
						return err
					}
					if r.Attempts > 1 {
						// Crash before receiving a POST ID: never repeat an uncertain write.
						if id == "" {
							return errors.New("interrupted list operation; reconcile manually")
						}
						r.ItemID = id
						return nil
					}
					if id != "" {
						return errors.New("list item already exists")
					}
					payload = []map[string]string{{"ip": ip.String(), "comment": tag}}
				}
				body, err := json.Marshal(payload)
				if err != nil {
					return err
				}
				var op cfResponse[listOperation]
				if err = request(ctx, client, method, items, body, headers, &op); err != nil {
					return err
				}
				if !op.Success || !event.ValidRef(op.Result.OperationID) {
					return errRequest
				}
				r.OperationID = op.Result.OperationID
				r.UpdatedAt = time.Now().UTC()
				if err = checkpoint(*r); err != nil {
					return err
				}
			}
			// Resume the recorded operation, including a pending DELETE.
			statusURL := lists + "bulk_operations/" + r.OperationID
			for {
				var check cfResponse[listOperation]
				if err := request(ctx, client, "GET", statusURL, nil, headers, &check); err != nil {
					return err
				}
				if !check.Success {
					return errRequest
				}
				switch check.Result.Status {
				case "completed":
					if revoke {
						return nil
					}
					id, err := ownedItem(ctx, client, items, headers, tag, ip)
					if err != nil {
						return err
					}
					if id == "" {
						return errors.New("created item not confirmed")
					}
					r.ItemID = id
					return nil
				case "pending", "running":
					select {
					case <-ctx.Done():
						return errRequest
					case <-time.After(200 * time.Millisecond):
					}
				case "failed":
					r.OperationID = ""
					return errors.New("list operation failed")
				default:
					return errRequest
				}
			}
		}}, nil
}

// After restart only the opaque tag survives. Walk the dedicated list using
// Cloudflare's cursor, without resolving or persisting an address.
func ownedItem(ctx context.Context, client *http.Client, items string, headers http.Header, tag string, ip netip.Addr) (string, error) {
	query := url.Values{}
	if ip.IsValid() {
		query.Set("search", ip.String())
	}
	for {
		endpoint := items
		if len(query) > 0 {
			endpoint += "?" + query.Encode()
		}
		var res cfResponse[[]listItem]
		if err := request(ctx, client, "GET", endpoint, nil, headers, &res); err != nil {
			return "", err
		}
		if !res.Success {
			return "", errRequest
		}
		for _, v := range res.Result {
			if ip.IsValid() {
				addr, err := netip.ParseAddr(v.IP)
				if err != nil || addr.Unmap() != ip {
					continue
				}
			} else if v.Comment != tag {
				continue
			}
			if v.Comment != tag || !event.ValidRef(v.ID) {
				return "", errors.New("list item ownership mismatch")
			}
			return v.ID, nil
		}
		next := res.ResultInfo.Cursors.After
		if next == "" {
			return "", nil
		}
		if next == query.Get("cursor") {
			return "", errRequest
		}
		query.Set("cursor", next)
	}
}
