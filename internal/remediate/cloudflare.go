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
	BaseURL   string            `json:"base_url"`
	Tenant    string            `json:"tenant"`
	AccountID string            `json:"account_id"`
	ListID    string            `json:"list_id"`
	APIToken  string            `json:"api_token"`
	Addresses map[string]string `json:"addresses"`
}

type listItem struct {
	ID      string `json:"id"`
	IP      string `json:"ip"`
	Comment string `json:"comment"`
}

type cfResponse[T any] struct {
	Success bool `json:"success"`
	Result  T    `json:"result"`
}

type listOperation struct {
	OperationID string `json:"operation_id"`
	Status      string `json:"status"`
}

func cloudflare(c CloudflareConfig, client *http.Client) (*adapter, error) {
	if c.BaseURL == "" {
		c.BaseURL = "https://api.cloudflare.com/client/v4"
	}
	if !endpoint(c.BaseURL) || strings.Contains(c.BaseURL, "?") || !event.ValidRef(c.Tenant) || !event.ValidRef(c.AccountID) || !event.ValidRef(c.ListID) || c.APIToken == "" || !validAddresses(c.Addresses) {
		return nil, errConfig
	}
	lists := strings.TrimRight(c.BaseURL, "/") + "/accounts/" + c.AccountID + "/rules/lists/"
	items := lists + c.ListID + "/items"
	token := []byte(c.APIToken)
	c.APIToken = ""
	c.Addresses = maps.Clone(c.Addresses)
	// Cloudflare accepts only one outstanding bulk operation per list.
	var mu sync.Mutex
	return &adapter{name: "cloudflare", reversible: true, close: func() { clear(token) }, accepts: func(v enforce.DecisionRecord) bool {
		return v.Scope == enforce.Network && v.TenantRef == c.Tenant && c.Addresses[v.TargetRef] != ""
	}, execute: func(ctx context.Context, r *Receipt) error {
		mu.Lock()
		defer mu.Unlock()
		headers := http.Header{"Authorization": {"Bearer " + string(token)}}
		ip := netip.MustParseAddr(c.Addresses[r.TargetRef]).Unmap()
		tag := "trailglass:" + r.ActionID
		lookup := func() (string, error) {
			var res cfResponse[[]listItem]
			if err := request(ctx, client, "GET", items+"?search="+url.QueryEscape(ip.String()), nil, headers, &res); err != nil {
				return "", err
			}
			if !res.Success {
				return "", errRequest
			}
			for _, v := range res.Result {
				addr, err := netip.ParseAddr(v.IP)
				if err != nil || addr.Unmap() != ip {
					continue
				}
				if v.Comment != tag || !event.ValidRef(v.ID) || r.ItemID != "" && r.ItemID != v.ID {
					return "", errors.New("list item ownership mismatch")
				}
				return v.ID, nil
			}
			return "", nil
		}
		id, err := lookup()
		if err != nil {
			return err
		}
		method := "POST"
		var payload any = []map[string]string{{"ip": ip.String(), "comment": tag}}
		if r.Operation == "revoke" {
			if id == "" {
				return nil
			}
			if r.ItemID == "" {
				return errors.New("missing owned item ID")
			}
			method = "DELETE"
			payload = map[string]any{"items": []map[string]string{{"id": id}}}
		} else if id != "" {
			if r.Attempts == 1 {
				return errors.New("list item already exists")
			}
			r.ItemID = id
			return nil
		} else if r.Attempts > 1 {
			return errors.New("interrupted list operation; reconcile manually")
		}
		body, _ := json.Marshal(payload)
		var op cfResponse[listOperation]
		if err = request(ctx, client, method, items, body, headers, &op); err != nil {
			return err
		}
		if !op.Success || !event.ValidRef(op.Result.OperationID) {
			return errRequest
		}
		// Query completion of the same asynchronous operation. Never resubmit it.
		statusURL := lists + "bulk_operations/" + op.Result.OperationID
		for {
			var check cfResponse[listOperation]
			if err = request(ctx, client, "GET", statusURL, nil, headers, &check); err != nil {
				return err
			}
			if !check.Success {
				return errRequest
			}
			switch check.Result.Status {
			case "completed":
				if method == "DELETE" {
					return nil
				}
				r.ItemID, err = lookup()
				if err != nil {
					return err
				}
				if r.ItemID == "" {
					return errors.New("created item not confirmed")
				}
				return nil
			case "pending", "running":
				select {
				case <-ctx.Done():
					return errRequest
				case <-time.After(200 * time.Millisecond):
				}
			default:
				return errors.New("list operation failed")
			}
		}
	}}, nil
}
