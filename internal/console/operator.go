package console

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/event"
)

type operatorCommand struct {
	Revision   uint64        `json:"revision"`
	Tenant     string        `json:"tenant_ref,omitempty"`
	Mode       enforce.Mode  `json:"mode,omitempty"`
	Scope      enforce.Scope `json:"scope,omitempty"`
	TargetRef  string        `json:"target_ref,omitempty"`
	TTLSeconds int           `json:"ttl_seconds,omitempty"`
	Reason     string        `json:"reason,omitempty"`
}

type operatorRecord struct {
	operatorCommand
	Action string    `json:"action"`
	At     time.Time `json:"at"`
}

// Browsers can omit Origin on same-origin GETs. Never accept contradictory
// headers, even if one of the two independently matches.
func sameOrigin(r *http.Request) bool {
	origins := r.Header.Values("Origin")
	sites := r.Header.Values("Sec-Fetch-Site")
	return len(origins)+len(sites) > 0 &&
		(len(origins) == 0 || len(origins) == 1 && origins[0] == "http://"+r.Host) &&
		(len(sites) == 0 || len(sites) == 1 && sites[0] == "same-origin")
}

func (s *LiveServer) operator(w http.ResponseWriter, r *http.Request) {
	if !sameOrigin(r) || len(r.Header.Values("Origin")) != 1 {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	const auth = "X-Trailglass-Operator"
	digest := sha256.Sum256([]byte(r.Header.Get(auth)))
	if len(r.Header.Values(auth)) != 1 || subtle.ConstantTimeCompare(digest[:], s.digest[:]) != 1 {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	body := http.MaxBytesReader(w, r.Body, 4096)
	defer body.Close()
	d := json.NewDecoder(body)
	d.DisallowUnknownFields()
	var cmd operatorCommand
	if d.Decode(&cmd) != nil || d.Decode(new(any)) != io.EOF || (cmd.Tenant != "" && cmd.Tenant != s.opts.Tenant) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	cmd.Tenant = s.opts.Tenant
	action := strings.TrimPrefix(r.URL.Path, "/api/operator/")
	if r.Method == http.MethodDelete {
		action = "unblock"
	}
	if !cmd.valid(action) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	record, status := s.execute(cmd, action)
	if status != http.StatusOK {
		w.WriteHeader(status)
		return
	}
	s.hub.notify()
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(record)
}

func operatorRef(v string) bool {
	return event.ValidRef(v) && !strings.HasPrefix(v, "tg_hk_")
}

func (cmd operatorCommand) valid(action string) bool {
	if cmd.Reason != "" && !operatorRef(cmd.Reason) {
		return false
	}
	if action == "mode" {
		return cmd.Mode.Valid() && cmd.Scope == "" && cmd.TargetRef == "" && cmd.TTLSeconds == 0
	}
	if cmd.Mode != "" || !operatorRef(cmd.TargetRef) {
		return false
	}
	switch cmd.Scope {
	case enforce.Session, enforce.FingerprintNet, enforce.HoneyKey, enforce.Network:
	default:
		return false
	}
	if action == "unblock" {
		return cmd.TTLSeconds == 0
	}
	return cmd.TTLSeconds > 0 && cmd.TTLSeconds <= 86400 && (action == "allowlist" || cmd.Reason != "")
}

// Serialize the precondition, mutation and audit append. Entries are values,
// so snapshots cannot change the history of an accepted command.
func (s *LiveServer) execute(cmd operatorCommand, action string) (operatorRecord, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if cmd.Revision != s.revision {
		return operatorRecord{}, http.StatusConflict
	}
	target := enforce.Target{Tenant: cmd.Tenant, Scope: cmd.Scope, Ref: cmd.TargetRef}
	ttl := time.Duration(cmd.TTLSeconds) * time.Second
	ok := true
	switch action {
	case "mode":
		ok = s.coord.SetMode(cmd.Mode)
	case "blocks":
		ok = s.coord.AddBlock(target, ttl)
	case "allowlist":
		ok = s.coord.AddAllowlist(target, ttl)
	case "unblock":
		ok = s.coord.TryRemoveBlock(target)
		if ok && s.opts.Remediation != nil {
			s.opts.Remediation.CancelAndRevoke(target.Tenant, target.Scope, target.Ref)
		}
	default:
		return operatorRecord{}, http.StatusBadRequest
	}
	if !ok {
		return operatorRecord{}, http.StatusServiceUnavailable
	}
	s.revision++
	cmd.Revision = s.revision
	entry := operatorRecord{cmd, action, time.Now().UTC()}
	if len(s.audit) == 256 {
		s.audit = s.audit[1:]
	}
	s.audit = append(s.audit, entry)
	return entry, http.StatusOK
}
