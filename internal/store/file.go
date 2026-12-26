package store

import (
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"time"
)

type snapshotFile struct {
	path string
	lock *os.File
}
type snapshot struct {
	Version      int
	Nonces       map[string]time.Time
	Restrictions []Restriction
	Budgets      map[string]budget
}

func (b budget) valid() bool {
	if b.Used < 0 || b.Inflight < len(b.Pending) || b.ExpiresAt.IsZero() {
		return false
	}
	if b.WindowID == "" {
		return b.Window == 0 && len(b.Pending) == 0 && b.Previous == nil
	}
	if b.Window <= 0 || len(b.Pending) > defaultLimit {
		return false
	}
	left := b.Used
	for id, cost := range b.Pending {
		if id == "" || cost < 0 || cost > left {
			return false
		}
		left -= cost
	}
	p := b.Previous
	return p == nil || p.Previous == nil && p.Window == b.Window && p.WindowID != b.WindowID &&
		!p.deadline().After(b.ExpiresAt) && p.valid()
}

// OpenFile returns a single-writer store. Lock a stable inode, since every
// successful commit replaces state.json. Use Redis for concurrent replicas.
func OpenFile(stateDir string, maxEntries int) (store *Memory, err error) {
	if stateDir == "" {
		return nil, ErrInvalid
	}
	if err = os.MkdirAll(stateDir, 0700); err != nil {
		return nil, err
	}
	lock, err := os.OpenFile(filepath.Join(stateDir, ".state.lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, lock.Close())
		}
	}()
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return nil, err
	}
	m := NewMemory(maxEntries)
	m.file = &snapshotFile{filepath.Join(stateDir, "state.json"), lock}
	var s snapshot
	if err = readPrivate(m.file.path, &s); errors.Is(err, os.ErrNotExist) {
		if err = m.flush(); err != nil {
			return nil, err
		}
		return m, nil
	} else if err != nil {
		return nil, err
	}
	if s.Version != 1 || s.Nonces == nil || s.Budgets == nil || s.Restrictions == nil {
		return nil, ErrInvalid
	}
	for key, exp := range s.Nonces {
		if len(key) != 64 || exp.IsZero() {
			return nil, ErrInvalid
		}
	}
	for key, b := range s.Budgets {
		if len(key) != 64 || !b.valid() {
			return nil, ErrInvalid
		}
	}
	m.nonces, m.budgets = s.Nonces, s.Budgets
	for _, r := range s.Restrictions {
		if !r.valid() {
			return nil, ErrInvalid
		}
		if _, ok := m.restrictions[r.key()]; ok {
			return nil, ErrInvalid
		}
		m.restrictions[r.key()] = r
	}
	m.prune(time.Now())
	if m.size() > m.limit {
		return nil, ErrCapacity
	}
	return m, nil
}

// Flush under the mutation lock before acknowledging success. A failed sync
// has an ambiguous commit point, so reject further use until reopened.
func (m *Memory) flush() error {
	if m.file != nil && m.failed == nil {
		m.failed = publish(m.file.path, snapshot{1, m.nonces, slices.AppendSeq([]Restriction{}, maps.Values(m.restrictions)), m.budgets})
	}
	return m.failed
}
