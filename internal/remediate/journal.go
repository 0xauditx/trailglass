// Package remediate executes explicitly enabled out-of-band restrictions.
package remediate

import (
	"bufio"
	"encoding/json"
	"errors"
	"os"
	"sync"
	"syscall"
	"time"

	"github.com/0xauditx/trailglass/internal/enforce"
)

type Receipt struct {
	ActionID    string        `json:"action_id"`
	DecisionID  string        `json:"decision_id"`
	TenantRef   string        `json:"tenant_ref"`
	Adapter     string        `json:"adapter"`
	Operation   string        `json:"operation"`
	Scope       enforce.Scope `json:"scope"`
	TargetRef   string        `json:"target_ref"`
	DetectorID  string        `json:"detector_id,omitempty"`
	State       string        `json:"state"`
	Reversible  bool          `json:"reversible"`
	CreatedAt   time.Time     `json:"created_at"`
	UpdatedAt   time.Time     `json:"updated_at"`
	ExpiresAt   time.Time     `json:"expires_at"`
	Attempts    int           `json:"attempts"`
	LastError   string        `json:"last_error"`
	Note        string        `json:"note,omitempty"`
	OperationID string        `json:"operation_id,omitempty"`
	ItemID      string        `json:"item_id,omitempty"`

	// The decision action is distinct from the adapter operation (apply/revoke).
	Action enforce.Action `json:"action,omitempty"`
}

func (r Receipt) persistent() bool {
	return r.Action == enforce.ActionBlock && !r.ExpiresAt.IsZero()
}

func (r Receipt) target() enforce.Target {
	return enforce.Target{Tenant: r.TenantRef, Scope: r.Scope, Ref: r.TargetRef}
}

type journal struct {
	mu     sync.Mutex
	f      *os.File
	err    error
	recent []Receipt
}

const maxActions = 65536

var errJournal = errors.New("remediation journal invalid or unavailable")

func valid(r Receipt) bool {
	if !validReferences(r) || !validRef(r.Adapter) || r.Adapter == "identity" && r.Scope != enforce.ScopeSession {
		return false
	}
	// Older journals contain only blocks and omit the decision action.
	if r.Action == "" {
		return !r.ExpiresAt.IsZero()
	}
	return r.persistent() || (!r.Reversible && notificationKind(r.Adapter) &&
		(r.Action == enforce.ActionBlock || r.Action == enforce.ActionChallenge))
}

func (j *journal) open(path string) (map[string]Receipt, error) {
	if st, err := os.Lstat(path); err == nil && !st.Mode().IsRegular() {
		return nil, errJournal
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_APPEND|os.O_CREATE|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	j.f = f
	if syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return nil, errJournal
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, errJournal
	}
	if info.Size() > 0 {
		var last [1]byte
		if _, err = f.ReadAt(last[:], info.Size()-1); err != nil || last[0] != '\n' {
			return nil, errJournal
		}
	}
	if err = f.Chmod(0600); err != nil {
		return nil, err
	}
	latest := map[string]Receipt{}
	scan := bufio.NewScanner(f)
	now := time.Now()
	for scan.Scan() {
		var r Receipt
		if json.Unmarshal(scan.Bytes(), &r) != nil || !valid(r) || r.ActionID != actionID(r) || r.Operation != "apply" && r.Operation != "revoke" || !r.Reversible && r.Operation == "revoke" {
			return nil, errJournal
		}
		switch r.State {
		case "pending", "applied", "revoked", "failed", "expired", "canceled":
		default:
			return nil, errJournal
		}
		j.remember(r)
		// Expired reversible operations still need a confirmed deletion.
		if r.ExpiresAt.After(now) || (r.Reversible && (r.State == "applied" || r.State == "pending" || r.needsRetry())) {
			latest[r.ActionID] = r
		} else {
			delete(latest, r.ActionID)
		}
		if len(latest) > maxActions {
			return nil, errJournal
		}
	}
	if err = scan.Err(); err != nil {
		return nil, err
	}
	return latest, nil
}

func (j *journal) remember(r Receipt) {
	if len(j.recent) >= 256 {
		j.recent = j.recent[1:]
	}
	j.recent = append(j.recent, r)
}

func (j *journal) write(r Receipt) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.err != nil {
		return j.err
	}
	if j.f != nil {
		if json.NewEncoder(j.f).Encode(r) != nil || j.f.Sync() != nil {
			j.err = errJournal
			return j.err
		}
	}
	j.remember(r)
	return nil
}

func (d *Dispatcher) Receipts() []Receipt {
	d.log.mu.Lock()
	defer d.log.mu.Unlock()
	return append([]Receipt{}, d.log.recent...)
}

func (r Receipt) needsRetry() bool {
	return r.State == "failed" && (r.Operation == "revoke" || r.Adapter == "cloudflare" && r.OperationID != "")
}
