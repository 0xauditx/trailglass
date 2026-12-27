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
	"github.com/0xauditx/trailglass/internal/live"
)

type operatorCommand struct {
	ClientRef     string        `json:"client_ref,omitempty"`
	RouteTemplate string        `json:"route_template,omitempty"`
	RulesHash     string        `json:"rules_hash,omitempty"`
	AllowanceID   string        `json:"allowance_id,omitempty"`
	Revision      uint64        `json:"revision"`
	Tenant        string        `json:"tenant_ref,omitempty"`
	Mode          enforce.Mode  `json:"mode,omitempty"`
	Scope         enforce.Scope `json:"scope,omitempty"`
	TargetRef     string        `json:"target_ref,omitempty"`
	TTLSeconds    int           `json:"ttl_seconds,omitempty"`
	Reason        string        `json:"reason,omitempty"`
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
	var action string
	switch r.Method + " " + r.URL.Path {
	case "POST /api/operator/mode":
		action = "mode"
	case "POST /api/operator/blocks":
		action = "blocks"
	case "DELETE /api/operator/blocks":
		action = "unblock"
	case "POST /api/operator/allowlist":
		action = "allowlist"
	case "POST /api/operator/route-allowances":
		action = "route_allow"
	case "DELETE /api/operator/route-allowances":
		action = "route_allowance_revoke"
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	cmd, err := decodeOperator(d, action)
	if err != nil || d.Decode(new(any)) != io.EOF || (cmd.Tenant != "" && cmd.Tenant != s.opts.Tenant) || !cmd.valid(action) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	cmd.Tenant = s.opts.Tenant
	record, status := s.execute(cmd, action)
	if status != http.StatusOK {
		w.WriteHeader(status)
		return
	}
	s.hub.notify()
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(record)
}

// Allowance commands have closed, distinct input shapes. In particular
// neither accepts an identity target, tenant override or caller-chosen scope.
func decodeOperator(d *json.Decoder, action string) (operatorCommand, error) {
	var cmd operatorCommand
	switch action {
	case "route_allow":
		var q struct {
			Revision      uint64 `json:"revision"`
			RulesHash     string `json:"rules_hash"`
			ClientRef     string `json:"client_ref"`
			RouteTemplate string `json:"route_template"`
			TTLSeconds    int    `json:"ttl_seconds"`
			Reason        string `json:"reason"`
		}
		if err := d.Decode(&q); err != nil {
			return cmd, err
		}
		cmd.Revision, cmd.RulesHash, cmd.ClientRef = q.Revision, q.RulesHash, q.ClientRef
		cmd.RouteTemplate, cmd.TTLSeconds, cmd.Reason = q.RouteTemplate, q.TTLSeconds, q.Reason
	case "route_allowance_revoke":
		var q struct {
			Revision    uint64 `json:"revision"`
			AllowanceID string `json:"allowance_id"`
		}
		if err := d.Decode(&q); err != nil {
			return cmd, err
		}
		cmd.Revision, cmd.AllowanceID = q.Revision, q.AllowanceID
	default:
		if err := d.Decode(&cmd); err != nil {
			return cmd, err
		}
	}
	return cmd, nil
}

func operatorRef(v string) bool {
	return event.ValidRef(v) && !strings.HasPrefix(v, "tg_hk_")
}

func (cmd operatorCommand) valid(action string) bool {
	if cmd.Reason != "" && !operatorRef(cmd.Reason) {
		return false
	}
	if action == "route_allowance_revoke" {
		return operatorRef(cmd.AllowanceID)
	}
	if action == "route_allow" {
		return cmd.RulesHash != "" && operatorRef(cmd.ClientRef) && cmd.RouteTemplate != "" && cmd.Reason != "" &&
			cmd.TTLSeconds >= 60 && cmd.TTLSeconds <= 86400
	}
	if cmd.AllowanceID != "" || cmd.ClientRef != "" || cmd.RouteTemplate != "" || cmd.RulesHash != "" {
		return false
	}
	if action == "mode" {
		return cmd.Mode.Valid() && cmd.Scope == "" && cmd.TargetRef == "" && cmd.TTLSeconds == 0
	}
	if cmd.Mode != "" || !operatorRef(cmd.TargetRef) {
		return false
	}
	if !cmd.Scope.Valid() || cmd.Scope == enforce.ScopeCredential && !enforce.ValidCredentialRef(cmd.TargetRef) {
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
	case "route_allow", "route_allowance_revoke":
		var a live.RouteAllowance
		var err error
		if action == "route_allow" {
			a, err = s.coord.CreateRouteAllowance(cmd.Tenant, cmd.RulesHash, cmd.ClientRef, cmd.RouteTemplate, cmd.Reason, ttl)
		} else {
			a, err = s.coord.RevokeRouteAllowance(cmd.Tenant, cmd.AllowanceID)
		}
		switch err {
		case nil:
			cmd.AllowanceID, cmd.ClientRef, cmd.Scope, cmd.RouteTemplate = a.AllowanceID, a.ClientRef, a.Scope, a.RouteTemplate
		case live.ErrAllowanceConflict:
			return operatorRecord{}, http.StatusConflict
		case live.ErrAllowanceMissing:
			return operatorRecord{}, http.StatusNotFound
		case live.ErrAllowanceInvalid:
			return operatorRecord{}, http.StatusBadRequest
		default:
			return operatorRecord{}, http.StatusServiceUnavailable
		}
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
