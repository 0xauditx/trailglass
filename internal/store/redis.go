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

const (
	prefix      = "tg:restriction:"
	seqKey      = "tg:rlog:seq"
	eventsKey   = "tg:rlog:events"
	journalSize = 4096
)

func (k restrictionKey) redisKey() string {
	return prefix + digest(k.Kind, k.Target.Tenant, string(k.Target.Scope), k.Target.Ref)
}

// Keep the sequence monotonic even after the idle journal expires. Include it
// in the member so identical writes occupy distinct sorted-set entries.
const restrictionScript = `
local key, counter, events = unpack(KEYS)
local item, ttl = unpack(ARGV)
local deleting = ttl == '0'
redis.call('INCR', counter)
local seq = redis.call('GET', counter)
if deleting then
  redis.call('DEL', key)
else
  redis.call('SET', key, item, 'PX', ttl)
end
local delta = '{"seq":' .. seq .. ',"delete":' .. tostring(deleting) .. ',"restriction":' .. item .. '}'
redis.call('ZADD', events, seq, delta)
redis.call('ZREMRANGEBYRANK', events, 0, -4097)
redis.call('EXPIRE', events, 3600)
return 1
`

func (r *Redis) Put(ctx context.Context, item Restriction) error {
	ttl := time.Until(item.ExpiresAt)
	if !item.valid() || ttl <= 0 {
		return ErrInvalid
	}
	return r.mutate(ctx, item, milliseconds(ttl))
}

func (r *Redis) Delete(ctx context.Context, kind string, target enforce.Target) error {
	item := Restriction{Kind: kind, Target: target}
	if !item.key().valid() {
		return ErrInvalid
	}
	return r.mutate(ctx, item, "0")
}

func (r *Redis) mutate(ctx context.Context, item Restriction, ttl string) error {
	b, err := json.Marshal(item)
	if err != nil {
		return err
	}
	v, err := r.command(ctx, "EVAL", restrictionScript, "3", item.key().redisKey(), seqKey, eventsKey, string(b), ttl)
	if err == nil && v != int64(1) {
		return errReply
	}
	return err
}

func (r *Redis) sequence(ctx context.Context) (uint64, error) {
	v, err := r.command(ctx, "GET", seqKey)
	if err != nil || v == nil {
		return 0, err
	}
	raw, ok := v.(string)
	n, err := strconv.ParseUint(raw, 10, 64)
	if !ok || err != nil {
		return 0, errReply
	}
	return n, nil
}

// Snapshot samples the cursor first so changes racing SCAN are replayed.
func (r *Redis) Snapshot(ctx context.Context) ([]Restriction, uint64, error) {
	seq, err := r.sequence(ctx)
	if err != nil {
		return nil, 0, err
	}
	rows, err := r.List(ctx)
	return rows, seq, err
}

func parseDelta(member, score any) (RestrictionDelta, error) {
	raw, ok := member.(string)
	// Require an explicit boolean. Missing or null must not become a put.
	var wire struct {
		Seq         uint64      `json:"seq"`
		Delete      *bool       `json:"delete"`
		Restriction Restriction `json:"restriction"`
	}
	if !ok || json.Unmarshal([]byte(raw), &wire) != nil || wire.Delete == nil ||
		wire.Seq == 0 || score != strconv.FormatUint(wire.Seq, 10) {
		return RestrictionDelta{}, errReply
	}
	item := wire.Restriction
	if *wire.Delete {
		if !item.key().valid() || !item.ExpiresAt.IsZero() || item.Reason != "" {
			return RestrictionDelta{}, errReply
		}
	} else if !item.valid() {
		return RestrictionDelta{}, errReply
	}
	return RestrictionDelta{Seq: wire.Seq, Delete: *wire.Delete, Restriction: item}, nil
}

// ChangesSince reads through a fixed high-water mark. Missing scores, including
// a trim between pages, invalidate the whole batch.
func (r *Redis) ChangesSince(ctx context.Context, after uint64) ([]RestrictionDelta, uint64, bool, error) {
	current, err := r.sequence(ctx)
	if err != nil || current == after {
		return nil, after, false, err
	}
	if current < after || current-after > journalSize {
		return nil, after, true, nil
	}
	changes := make([]RestrictionDelta, 0, current-after)
	for cursor := after; cursor < current; {
		// Even 128 fully JSON-escaped 1024-byte reasons fit under maxReply.
		end := cursor + min(current-cursor, 128)
		v, err := r.command(ctx, "ZRANGEBYSCORE", eventsKey, "("+strconv.FormatUint(cursor, 10), strconv.FormatUint(end, 10), "WITHSCORES")
		if err != nil {
			return nil, after, false, err
		}
		values, ok := v.([]any)
		if !ok || len(values)%2 != 0 {
			return nil, after, false, errReply
		}
		for i := 0; i < len(values); i += 2 {
			d, err := parseDelta(values[i], values[i+1])
			if err != nil || d.Seq <= cursor || d.Seq > end {
				return nil, after, false, errReply
			}
			if d.Seq != cursor+1 {
				return nil, after, true, nil
			}
			changes = append(changes, d)
			cursor = d.Seq
		}
		if cursor != end {
			return nil, after, true, nil
		}
	}
	return changes, current, false, nil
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
// The first grant starts a window. The second half of its TTL is reserved
// for late settlements. RENAME preserves that deadline across rollover.
const budgetScript = `
local key, prev = KEYS[1], KEYS[2]
local op, delta, threshold, limit, duration, id, window, actual = unpack(ARGV)
local field = 'pending:' .. id
local function greater(a,b)
  return #a > #b or (#a == #b and a > b)
end
local function restoreSettled()
  if not redis.call('HGET',key,'settled') then
    -- Upgrade an existing window once, without rounding 64-bit costs in Lua.
    local fields = redis.call('HGETALL',key)
    redis.call('HSET',key,'settled',redis.call('HGET',key,'used'))
    for i=1,#fields,2 do
      if string.sub(fields[i],1,8) == 'pending:' and fields[i+1] ~= '0' then
        if redis.call('HINCRBY',key,'settled','-' .. fields[i+1]) < 0 then
          redis.call('HSET',key,'settled','0')
          break
        end
      end
    end
  end
end
local current = redis.call('HGET',key,'window')
if op == 'reserve' or op == 'check' then
  local ttl = redis.call('PTTL',key)
  if current and ttl <= tonumber(duration) then
    if op == 'check' then return {0,'0','0',''} end
    redis.call('RENAME',key,prev)
    current = false
    ttl = -2
  end
  local used = redis.call('HGET',key,'used') or '0'
  local inflight = redis.call('HGET',key,'inflight') or '0'
  if string.sub(threshold,1,1) == '-' or greater(used,threshold) or
     (limit ~= '0' and not greater(limit,inflight)) then
    local remaining = current and ttl - tonumber(duration) or ttl
    return {0,used,inflight,'',math.max(0,remaining)}
  end
  if op == 'check' then return {0,used,inflight,''} end
  if not greater('65536',inflight) then return {-1,used,inflight,''} end
  if current then restoreSettled() end
  redis.call('HINCRBY',key,'used',delta)
  redis.call('HINCRBY',key,'inflight',1)
  redis.call('HSET',key,field,delta)
  if not current then
    current = window
    redis.call('HSET',key,'window',current,'settled',used)
    if ttl < 0 then ttl = tonumber(duration) end
    redis.call('PEXPIRE',key,ttl + tonumber(duration))
  end
else
  if current ~= window then
    key = prev
    current = redis.call('HGET',key,'window')
    if current ~= window then return {'expired','0'} end
  end
  local pending = redis.call('HGET',key,field)
  restoreSettled()
  if pending then
    if pending ~= threshold then return {'error','0'} end
    redis.call('HINCRBY',key,'used',delta)
    redis.call('HINCRBY',key,'settled',actual)
    redis.call('HINCRBY',key,'inflight',-1)
    redis.call('HDEL',key,field)
  end
  return {pending and 'applied' or 'already_consumed',redis.call('HGET',key,'settled')}
end
return {1,redis.call('HGET',key,'used'),redis.call('HGET',key,'inflight'),current}
`

func (r *Redis) budget(ctx context.Context, lease BudgetLease, op string, delta, threshold int64, limit int) (BudgetGrant, error) {
	key := "tg:budget:" + lease.Key
	args := []string{"EVAL", budgetScript, "2", key, key + ":previous", op, strconv.FormatInt(delta, 10), strconv.FormatInt(threshold, 10), strconv.Itoa(limit), milliseconds(lease.Window), lease.ID, lease.WindowID}
	v, err := r.command(ctx, args...)
	if err != nil {
		return BudgetGrant{Degraded: true}, err
	}
	a, ok := v.([]any)
	if !ok || (len(a) != 4 && len(a) != 5) {
		return BudgetGrant{Degraded: true}, errReply
	}
	if a[0] == int64(-1) {
		return BudgetGrant{Degraded: true}, ErrCapacity
	}
	used, _ := a[1].(string)
	count, _ := a[2].(string)
	window, ok := a[3].(string)
	u, err := strconv.ParseInt(used, 10, 64)
	n, e := strconv.Atoi(count)
	if !ok || err != nil || e != nil || u < 0 || n < 0 || (a[0] != int64(0) && a[0] != int64(1)) {
		return BudgetGrant{Degraded: true}, errReply
	}
	// Only a denied reservation (or read-only check) has a fifth
	// field. It is the server's admission TTL, measured in milliseconds.
	if len(a) == 5 {
		if a[0] != int64(0) {
			return BudgetGrant{Degraded: true}, errReply
		}
		ms, ok := a[4].(int64)
		if !ok || ms < 0 || ms > 1+int64((lease.Window-1)/time.Millisecond) {
			return BudgetGrant{Degraded: true}, errReply
		}
		return deniedGrant(u, threshold, n, time.Duration(ms)*time.Millisecond), nil
	}
	g := BudgetGrant{Allowed: a[0] == int64(1), Used: u, Inflight: n}
	if op == "reserve" && !g.Allowed || op == "check" && g.Allowed {
		return BudgetGrant{Degraded: true}, errReply
	}
	if op == "reserve" && g.Allowed {
		if window == "" || n == 0 {
			return BudgetGrant{Degraded: true}, errReply
		}
		lease.WindowID = window
		g.Lease = lease
	}
	return g, nil
}

func (r *Redis) Reserve(ctx context.Context, q BudgetReservation) (BudgetGrant, error) {
	if !q.valid() {
		return BudgetGrant{}, ErrInvalid
	}
	op := "reserve"
	if q.CheckOnly {
		op = "check"
	}
	return r.budget(ctx, q.lease(), op, q.Cost, q.Limit-q.Cost, q.MaxInflight)
}

func (r *Redis) SettleBudget(ctx context.Context, lease BudgetLease, actual int64) (Settlement, error) {
	failure := Settlement{Outcome: SettlementError}
	if !lease.valid() || actual < 0 {
		return failure, ErrInvalid
	}
	key := "tg:budget:" + lease.Key
	v, err := r.command(ctx, "EVAL", budgetScript, "2", key, key+":previous", "settle",
		strconv.FormatInt(actual-lease.Reserved, 10), strconv.FormatInt(lease.Reserved, 10),
		"0", milliseconds(lease.Window), lease.ID, lease.WindowID, strconv.FormatInt(actual, 10))
	if err != nil {
		return failure, err
	}
	a, ok := v.([]any)
	if !ok || len(a) != 2 {
		return failure, errReply
	}
	name, _ := a[0].(string)
	raw, _ := a[1].(string)
	used, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || used < 0 {
		return failure, errReply
	}
	outcome := SettlementOutcome(name)
	switch outcome {
	case SettlementApplied, SettlementAlreadyConsumed, SettlementExpired:
		return Settlement{Used: used, Outcome: outcome}, nil
	case SettlementError:
		return failure, ErrSettlement
	default:
		return failure, errReply
	}
}
