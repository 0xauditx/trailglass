package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"
)

// mockJournal is protected by mockRedis.mu, including the corresponding
// restriction mutation. Scores are unique, consecutive integers until trim.
type mockJournal struct {
	seq                 uint64
	events              map[uint64]string
	expires             time.Time
	scans, gets, ranges int
	onScan              func()
}

func (m *mockRedis) handleJournal(a []string) string {
	j := &m.journal
	now := time.Now()
	if !now.Before(j.expires) {
		j.events = nil
	}
	switch a[0] {
	case "SCAN":
		j.scans++
		if j.onScan != nil {
			j.onScan()
			j.onScan = nil
		}
	case "GET":
		if len(a) != 2 || a[1] != "tg:rlog:seq" {
			return "-ERR key\r\n"
		}
		j.gets++
		if j.seq == 0 {
			return "$-1\r\n"
		}
		return bulk(strconv.FormatUint(j.seq, 10))
	case "EVAL":
		if a[1] != restrictionScript {
			return ""
		}
		if len(a) != 8 || a[2] != "3" || a[4] != "tg:rlog:seq" || a[5] != "tg:rlog:events" {
			return "-ERR script\r\n"
		}
		ms, err := strconv.ParseInt(a[7], 10, 64)
		var item Restriction
		if err != nil || ms < 0 || json.Unmarshal([]byte(a[6]), &item) != nil || a[3] != item.key().redisKey() {
			return "-ERR restriction\r\n"
		}
		if ms == 0 {
			delete(m.kv, a[3])
			delete(m.expires, a[3])
		} else {
			m.kv[a[3]] = a[6]
			m.expires[a[3]] = now.Add(time.Duration(ms) * time.Millisecond)
		}
		if j.events == nil {
			j.events = make(map[uint64]string)
		}
		j.seq++
		j.events[j.seq] = fmt.Sprintf(`{"seq":%d,"delete":%t,"restriction":%s}`, j.seq, ms == 0, a[6])
		if j.seq > 4096 {
			delete(j.events, j.seq-4096)
		}
		j.expires = now.Add(time.Hour)
		return ":1\r\n"
	case "ZRANGEBYSCORE":
		if len(a) != 5 || a[1] != "tg:rlog:events" || !strings.HasPrefix(a[2], "(") || a[4] != "WITHSCORES" {
			return "-ERR range\r\n"
		}
		from, err := strconv.ParseUint(a[2][1:], 10, 64)
		to, endErr := strconv.ParseUint(a[3], 10, 64)
		if err != nil || endErr != nil || to <= from || to-from > 4096 {
			return "-ERR scores\r\n"
		}
		j.ranges++
		var values []string
		for from < to {
			from++
			if event, ok := j.events[from]; ok {
				values = append(values, bulk(event), bulk(strconv.FormatUint(from, 10)))
			}
		}
		return fmt.Sprintf("*%d\r\n", len(values)) + strings.Join(values, "")
	}
	return ""
}

func journalPut(t *testing.T, item Restriction) []string {
	t.Helper()
	data, err := json.Marshal(item)
	if err != nil {
		t.Fatal(err)
	}
	return []string{"EVAL", restrictionScript, "3", item.key().redisKey(), seqKey, eventsKey, string(data), "60000"}
}

func TestRedisSnapshotCursorBeforeScan(t *testing.T) {
	m := startRedis(t)
	r := m.client(t)
	item := sample("allowlist")
	args := journalPut(t, item)
	m.mu.Lock()
	m.journal.onScan = func() { m.handleJournal(args) }
	m.mu.Unlock()
	rows, seq, err := r.Snapshot(t.Context())
	if err != nil || seq != 0 || len(rows) != 1 || rows[0] != item {
		t.Fatal("expected a mutation during SCAN", seq, rows, err)
	}
	changes, next, full, err := r.ChangesSince(t.Context(), seq)
	if err != nil || full || next != 1 || len(changes) != 1 || changes[0].Restriction != item {
		t.Fatal("missed concurrent mutation", changes, next, full, err)
	}
}

func TestRedisJournalWrap(t *testing.T) {
	m := startRedis(t)
	args := journalPut(t, sample("block"))
	for range 4097 {
		if reply := m.handle(args); reply != ":1\r\n" {
			t.Fatal(reply)
		}
	}
	r := m.client(t)
	ctx := t.Context()
	if changes, next, full, err := r.ChangesSince(ctx, 0); err != nil || !full || next != 0 || len(changes) != 0 {
		t.Fatal("expected rollover", len(changes), next, full, err)
	}
	if changes, next, full, err := r.ChangesSince(ctx, 1); err != nil || full || next != 4097 || len(changes) != 4096 {
		t.Fatal("lost retained range", len(changes), next, full, err)
	}
}

func TestRedisJournalReplay(t *testing.T) {
	m := startRedis(t)
	writer, reader := m.client(t), m.client(t)
	ctx := t.Context()
	block := sample("block")
	block.Reason = strings.Repeat("\x00", 1024)
	before := writer.Stats().Commands
	for range 170 {
		if err := writer.Put(ctx, block); err != nil {
			t.Fatal(err)
		}
	}
	for range 2 {
		if err := writer.Delete(ctx, block.Kind, block.Target); err != nil {
			t.Fatal(err)
		}
	}
	if writer.Stats().Commands-before != 172 {
		t.Fatal("expected a single EVAL per mutation")
	}
	changes, next, full, err := reader.ChangesSince(ctx, 0)
	if err != nil || full || next != 172 || len(changes) != 172 {
		t.Fatal(len(changes), next, full, err)
	}
	for i, change := range changes {
		want := block
		if i >= 170 {
			want = Restriction{Kind: block.Kind, Target: block.Target}
		}
		if change.Seq != uint64(i+1) || change.Delete != (i >= 170) || change.Restriction != want {
			t.Fatalf("incorrect event %d", i+1)
		}
	}
	before = reader.Stats().Commands
	if changes, n, full, err := reader.ChangesSince(ctx, next); err != nil || full || n != next || len(changes) != 0 || reader.Stats().Commands != before+1 {
		t.Fatal("idle read", n, full, err)
	}
}

func TestRedisJournalDiscontinuity(t *testing.T) {
	m := startRedis(t)
	r := m.client(t)
	ctx := t.Context()
	item := sample("block")
	for range 3 {
		if err := r.Put(ctx, item); err != nil {
			t.Fatal(err)
		}
	}
	check := func(after uint64, wantErr error) {
		t.Helper()
		changes, next, full, err := r.ChangesSince(ctx, after)
		if len(changes) != 0 || next != after || full != (wantErr == nil) || !errors.Is(err, wantErr) {
			t.Fatal(len(changes), next, full, err)
		}
	}
	m.mu.Lock()
	event := m.journal.events[2]
	m.mu.Unlock()
	for _, bad := range []string{
		"{", "null", `{"seq":2,"delete":true}`, `{"seq":2,"delete":false,"restriction":{}}`,
		strings.Replace(event, `"delete":false,`, "", 1),
		strings.Replace(event, `"seq":2`, `"seq":3`, 1),
	} {
		m.mu.Lock()
		m.journal.events[2] = bad
		m.mu.Unlock()
		check(0, errReply)
	}
	m.mu.Lock()
	delete(m.journal.events, 2)
	m.mu.Unlock()
	check(0, nil) // interior gap
	check(4, nil) // sequence moved backwards
	m.mu.Lock()
	m.journal.expires = time.Now().Add(-time.Second)
	m.mu.Unlock()
	check(2, nil) // journal expired, counter survived
	m.mu.Lock()
	m.journal.seq = 0
	m.mu.Unlock()
	check(3, nil) // flushed database
}

// MockRedisClient shares the package's RESP fixture with external store tests.
func MockRedisClient(t *testing.T) *Redis {
	t.Helper()
	return startRedis(t).client(t)
}
