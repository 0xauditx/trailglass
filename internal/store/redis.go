package store

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/0xauditx/trailglass/internal/enforce"
)

func milliseconds(d time.Duration) string {
	return strconv.FormatInt(1+int64((d-1)/time.Millisecond), 10)
}

func (r *Redis) Consume(ctx context.Context, tenant, nonce string, expiresAt time.Time) (bool, error) {
	ttl := time.Until(expiresAt)
	if tenant == "" || nonce == "" || ttl <= 0 {
		return false, ErrInvalid
	}
	v, err := r.command(ctx, "SET", "tg:nonce:"+digest(tenant, nonce), "1", "PX", milliseconds(ttl), "NX")
	if err != nil || v == nil {
		return false, err
	}
	if v != simple("OK") {
		return false, errReply
	}
	return true, nil
}

const prefix = "tg:restriction:"

func (k restrictionKey) redisKey() string {
	return prefix + digest(k.Kind, k.Target.Tenant, string(k.Target.Scope), k.Target.Ref)
}

func (r *Redis) Put(ctx context.Context, item Restriction) error {
	ttl := time.Until(item.ExpiresAt)
	if !item.valid() || ttl <= 0 {
		return ErrInvalid
	}
	b, err := json.Marshal(item)
	if err != nil {
		return err
	}
	v, err := r.command(ctx, "SET", item.key().redisKey(), string(b), "PX", milliseconds(ttl))
	if err == nil && v != simple("OK") {
		return errReply
	}
	return err
}
func (r *Redis) Delete(ctx context.Context, kind string, target enforce.Target) error {
	k := restrictionKey{kind, target}
	if !k.valid() {
		return ErrInvalid
	}
	v, err := r.command(ctx, "DEL", k.redisKey())
	if err == nil && v != int64(0) && v != int64(1) {
		return errReply
	}
	return err
}

// SCAN may repeat keys or return an empty page. Bound both work and memory,
// and never publish a partial view as a successful snapshot.
func (r *Redis) List(ctx context.Context) ([]Restriction, error) {
	cursor := "0"
	seen := make(map[string]bool)
	var out []Restriction
	for page := 0; page < defaultLimit; page++ {
		v, err := r.command(ctx, "SCAN", cursor, "MATCH", prefix+"*", "COUNT", "256")
		if err != nil {
			return nil, err
		}
		pair, ok := v.([]any)
		if !ok || len(pair) != 2 {
			return nil, errReply
		}
		cursor, ok = pair[0].(string)
		if !ok {
			return nil, errReply
		}
		if _, err = strconv.ParseUint(cursor, 10, 64); err != nil {
			return nil, errReply
		}
		keys, ok := pair[1].([]any)
		if !ok {
			return nil, errReply
		}
		for len(keys) > 0 {
			n := min(64, len(keys))
			args := []string{"MGET"}
			for _, raw := range keys[:n] {
				key, ok := raw.(string)
				if !ok || !strings.HasPrefix(key, prefix) || len(key) != len(prefix)+64 {
					return nil, errReply
				}
				if !seen[key] {
					if len(seen) >= defaultLimit {
						return nil, ErrCapacity
					}
					seen[key] = true
					args = append(args, key)
				}
			}
			keys = keys[n:]
			if len(args) == 1 {
				continue
			}
			v, err = r.command(ctx, args...)
			if err != nil {
				return nil, err
			}
			values, ok := v.([]any)
			if !ok || len(values) != len(args)-1 {
				return nil, errReply
			}
			for i, raw := range values {
				if raw == nil {
					continue
				}
				data, ok := raw.(string)
				var item Restriction
				if !ok || json.Unmarshal([]byte(data), &item) != nil || !item.valid() || item.key().redisKey() != args[i+1] {
					return nil, errReply
				}
				if time.Now().Before(item.ExpiresAt) {
					out = append(out, item)
				}
			}
		}
		if cursor == "0" {
			return out, nil
		}
	}
	return nil, ErrCapacity
}

// Keep byte counts as decimal strings: Redis Lua numbers lose integer
// precision above 2^53. HINCRBY performs checked signed 64-bit arithmetic.
// A window starts on first grant and settlement never extends its TTL.
const budgetScript = `
local key = KEYS[1]
local used = redis.call('HGET', key, 'used') or '0'
local inflight = redis.call('HGET', key, 'inflight') or '0'
local function greater(a,b)
  return #a > #b or (#a == #b and a > b)
end
if ARGV[1] == 'reserve' then
  if string.sub(ARGV[3],1,1) == '-' or greater(used,ARGV[3]) or
     (ARGV[4] ~= '0' and not greater(ARGV[4],inflight)) then
    return {0,used,inflight}
  end
  local fresh = redis.call('EXISTS',key) == 0
  redis.call('HINCRBY',key,'used',ARGV[2])
  redis.call('HINCRBY',key,'inflight',1)
  if fresh then redis.call('PEXPIRE',key,ARGV[5]) end
else
  if inflight == '0' or greater(ARGV[3],used) then return {0,used,inflight} end
  redis.call('HINCRBY',key,'used',ARGV[2])
  redis.call('HINCRBY',key,'inflight',-1)
end
return {1,redis.call('HGET',key,'used'),redis.call('HGET',key,'inflight')}
`

func (r *Redis) budget(ctx context.Context, q BudgetReservation, op string, delta, threshold int64) (BudgetGrant, error) {
	v, err := r.command(ctx, "EVAL", budgetScript, "1", "tg:budget:"+q.key(), op, strconv.FormatInt(delta, 10), strconv.FormatInt(threshold, 10), strconv.Itoa(q.MaxInflight), milliseconds(q.Window))
	if err != nil {
		return BudgetGrant{Degraded: true}, err
	}
	a, ok := v.([]any)
	if !ok || len(a) != 3 || (a[0] != int64(0) && a[0] != int64(1)) {
		return BudgetGrant{Degraded: true}, errReply
	}
	used, _ := a[1].(string)
	count, _ := a[2].(string)
	u, err := strconv.ParseInt(used, 10, 64)
	n, e := strconv.Atoi(count)
	if err != nil || e != nil || u < 0 || n < 0 {
		return BudgetGrant{Degraded: true}, errReply
	}
	return BudgetGrant{Allowed: a[0] == int64(1), Used: u, Inflight: n}, nil
}
func (r *Redis) Reserve(ctx context.Context, q BudgetReservation) (BudgetGrant, error) {
	if !q.valid() {
		return BudgetGrant{}, ErrInvalid
	}
	return r.budget(ctx, q, "reserve", q.Cost, q.Limit-q.Cost)
}
func (r *Redis) Settle(ctx context.Context, tenant, scopeKey, routeKey string, window time.Duration, reserved, actual int64) (int64, error) {
	q := BudgetReservation{Tenant: tenant, ScopeKey: scopeKey, RouteKey: routeKey, Window: window, Cost: reserved}
	if !q.valid() || actual < 0 {
		return 0, ErrInvalid
	}
	g, err := r.budget(ctx, q, "settle", actual-reserved, reserved)
	if err == nil && !g.Allowed {
		return 0, ErrSettlement
	}
	return g.Used, err
}
