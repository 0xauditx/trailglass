package history

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/0xauditx/trailglass/internal/budget"
	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/rules"
	embedded "github.com/0xauditx/trailglass/rules"
)

func fixture(t *testing.T) Options {
	t.Helper()
	p := t.TempDir()
	b, err := embedded.Builtin.ReadFile("behaviors.json")
	if err != nil {
		t.Fatal(err)
	}
	b = bytes.Replace(b, []byte(`"route_overrides": []`), []byte(`"route_overrides":[
 {"path_prefix":"/exports/","challenge_records":2,"block_records":3,"challenge_pages":2,"block_pages":3},
 {"path_prefix":"/exports/teams/","challenge_records":3,"block_records":4,"challenge_pages":2,"block_pages":3}]`), 1)
	if err = os.WriteFile(filepath.Join(p, "behaviors.json"), b, 0600); err != nil {
		t.Fatal(err)
	}
	pack, err := rules.Load(p)
	if err != nil {
		t.Fatal(err)
	}
	return Options{Dir: filepath.Join(t.TempDir(), "capture"), Templates: []string{"/exports/teams/{team}"}, Rules: pack, Mode: enforce.ModeShadow, PlanTTL: time.Minute}
}

func TestHistoryPrivacyOrderAndDrain(t *testing.T) {
	o := fixture(t)
	w, err := Open(o)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if cap(w.queue) != 4096 {
		t.Fatal("wrong capacity")
	}
	if other, err := Open(o); err == nil {
		other.Close()
		t.Fatal("concurrent writer")
	}
	d := enforce.DecisionRecord{Mode: o.Mode, Action: enforce.ActionAllow, BudgetRouteKey: "raw-lease", TargetRef: "raw-client"}
	for i, route := range []string{"/exports/teams/{team}", "/exports/teams/private-slug", "/private-slug", "/192.0.2.5"} {
		id := "raw-request" + string(rune('a'+i))
		w.Admit(id, enforce.Target{Tenant: "raw-tenant", Scope: enforce.ScopeCredential, Ref: "raw-client"}, route, budget.Facts{Method: "GET", PaginationStep: id}, false, true, o.Rules, d)
		w.Reserve(id, true, d)
		w.Settle(id, 2, true)
		w.Observe(id, Response{Records: 2, Bytes: 7, Status: 200})
	}
	w.Drop()
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(o.Dir)
	if err != nil || st.Mode().Perm() != 0700 {
		t.Fatal("unsafe directory")
	}
	files, err := os.ReadDir(o.Dir)
	if err != nil || len(files) != 2 {
		t.Fatal("missing manifest/segment", err)
	}
	for _, file := range files {
		st, err := file.Info()
		if err != nil || st.Mode() != 0600 {
			t.Fatal("unsafe file")
		}
		b, err := os.ReadFile(filepath.Join(o.Dir, file.Name()))
		if err != nil {
			t.Fatal(err)
		}
		for _, raw := range []string{"private-slug", "raw-", "192.0.2.5", "sensitive_keys", "lease", "Authorization", "Cookie"} {
			if bytes.Contains(b, []byte(raw)) {
				t.Fatalf("forbidden field %q", raw)
			}
		}
	}
	var requests []Request
	var id string
	n := 0
	err = Read(o.Dir, "", func(h Header) {
		if h.Dropped != 1 || !h.Sealed || h.LastSequence != 16 || h.D10.MaxInflight == 0 || h.RulesHash != o.Rules.Hash() {
			t.Fatal("invalid seal")
		}
	}, func(e Event) error {
		if e.Type != []string{RequestAdmit, LedgerReserve, LedgerSettle, ResponseObserve}[n%4] || e.Sequence != uint64(n+1) {
			t.Fatal("out of order")
		}
		if e.Request != nil {
			requests = append(requests, *e.Request)
			id = e.RequestID
			if id == e.Request.PaginationStep {
				t.Fatal("HMAC domains collide")
			}
		}
		if id != e.RequestID {
			t.Fatal("correlation")
		}
		n++
		return nil
	})
	if err != nil || n != 16 || requests[0].Source != Template || requests[1].Source != Override || requests[1].Route != "/exports/teams/" ||
		requests[2].Source != Unmapped || requests[3].Route != Unmapped || requests[2].RouteID == requests[3].RouteID || requests[0].Client != requests[3].Client {
		t.Fatal("incorrect projection", err, n)
	}
}

func TestHistoryRotationAndBound(t *testing.T) {
	o := fixture(t)
	// Exercise the production rotation and retention code at a smaller scale.
	if err := os.Mkdir(o.Dir, 0700); err != nil {
		t.Fatal(err)
	}
	dir, err := os.Open(o.Dir)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	s := sink{dir: dir, limit: 6800, segmentLimit: 3200, manifest: Manifest{Version: Version, Routes: map[string]Mapping{}},
		header: Header{Type: CaptureHeader, Version: Version, InstanceID: "instance", KeyEpoch: "epoch", RulesHash: o.Rules.Hash(), D10: Project(o.Rules), PlanTTL: o.PlanTTL, Mode: o.Mode, Started: time.Now().UTC(), RouteCapacity: 4096}}
	if err = s.init(); err != nil {
		t.Fatal(err)
	}
	defer s.closeFile()
	for i := uint64(1); i <= 48; i++ {
		if err = s.append(item{Event: Event{Type: ResponseObserve, Sequence: i, At: time.Now().UTC(), RequestID: strings.Repeat("a", 64), Response: &Response{Status: 200}}}, 0); err != nil {
			t.Fatal(err)
		}
	}
	if err = s.seal(3); err != nil {
		t.Fatal(err)
	}
	total := int64(0)
	files, err := os.ReadDir(o.Dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range files {
		if filename.MatchString(e.Name()) {
			info, err := e.Info()
			if err != nil || info.Size() > s.segmentLimit {
				t.Fatal("oversized segment")
			}
			total += info.Size()
		}
	}
	if total > s.limit || s.header.Segment < 3 || len(s.retained) >= int(s.header.Segment) {
		t.Fatal("unbounded history")
	}
	if err = Read(o.Dir, "", func(h Header) {
		if !h.Sealed {
			t.Fatal("unsealed rotation")
		}
	}, func(Event) error { return nil }); err != nil {
		t.Fatal(err)
	}
}

func TestHistoryNoFollowAndDrops(t *testing.T) {
	o := fixture(t)
	target := t.TempDir()
	if err := os.Symlink(target, o.Dir); err != nil {
		t.Fatal(err)
	}
	if w, err := Open(o); err == nil {
		w.Close()
		t.Fatal("followed directory symlink")
	}
	o.Dir = filepath.Join(t.TempDir(), "history")
	if err := os.Mkdir(o.Dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(o.Dir, "routes.json")); err != nil {
		t.Fatal(err)
	}
	if w, err := Open(o); !errors.Is(err, ErrInvalid) {
		if w != nil {
			w.Close()
		}
		t.Fatal("followed sidecar symlink")
	}
	w := &Writer{queue: make(chan item, 1), start: time.Now()}
	w.offer(item{})
	w.offer(item{})
	if w.Dropped() != 1 {
		t.Fatal("full queue must drop immediately")
	}
}

func TestOneRecordShortcutHistory(t *testing.T) {
	o := fixture(t)
	o.Rules = o.Rules.WithBudgetDefaults(true, 1, 0)
	w, err := Open(o)
	if err != nil {
		t.Fatal(err)
	}
	for _, route := range []string{"/mcp/tool/first", "/mcp/tool/second"} {
		w.Admit(route, enforce.Target{Tenant: "test", Scope: enforce.ScopeCredential, Ref: "test"}, route, budget.Facts{Method: "POST", MCPExport: true}, false, false, o.Rules, enforce.DecisionRecord{Mode: o.Mode, Action: enforce.ActionAllow})
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	ids := map[string]bool{}
	err = Read(o.Dir, "", func(h Header) {
		if h.D10.BlockRecords != 1 || h.D10.ChallengeRecords != 1 {
			t.Fatal("single-record budget lost")
		}
	}, func(e Event) error {
		if e.Request.Route != Unmapped {
			t.Fatal("unconfigured tool name exposed")
		}
		ids[e.Request.RouteID] = true
		return nil
	})
	if err != nil || len(ids) != 2 {
		t.Fatal("distinct tool windows lost", err)
	}
}
