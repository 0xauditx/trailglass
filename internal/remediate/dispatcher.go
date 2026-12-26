package remediate

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/event"
	"github.com/0xauditx/trailglass/internal/evidence"
)

type breaker struct {
	failures int
	until    time.Time
	probe    bool
}

func (b *breaker) admit(now time.Time) bool {
	if b.until.IsZero() {
		return true
	}
	if b.probe || now.Before(b.until) {
		return false
	}
	b.probe = true
	return true
}

func (b *breaker) finish(ok, probe bool, limit int, cooldown time.Duration) {
	if !probe && !b.until.IsZero() {
		return
	}
	if ok {
		*b = breaker{}
		return
	}
	b.failures++
	b.probe = false
	if b.failures >= limit {
		b.until = time.Now().Add(cooldown)
	}
}

type action struct {
	r                     Receipt
	busy, cancel, restore bool
}

type Dispatcher struct {
	mu              sync.Mutex
	client          *http.Client
	adapters        map[string]*adapter
	actions         map[string]*action
	active          map[string]*action
	queue           chan *action
	stop            chan struct{}
	wg              sync.WaitGroup
	closed, enabled bool
	ctx             context.Context
	cancel          context.CancelFunc
	pending         int
	idle            chan struct{}
	log             journal
	failures        int
	cooldown        time.Duration
	failed          atomic.Uint64
	dropped         atomic.Uint64
}

func validRef(s string) bool {
	return event.ValidRef(s) && !strings.HasPrefix(s, "tg_hk_")
}

func validReferences(r Receipt) bool {
	switch r.Scope {
	case enforce.Network, enforce.FingerprintNet, enforce.Session, enforce.HoneyKey:
	default:
		return false
	}
	return validRef(r.DecisionID) && validRef(r.TenantRef) && validRef(r.TargetRef) &&
		(r.DetectorID == "" || event.ValidRef(r.DetectorID))
}

func actionID(r Receipt) string {
	return evidence.ID(r.TenantRef, r.Adapter, r.DecisionID, string(r.Scope), r.TargetRef)
}

func activeKey(r Receipt) string {
	return evidence.ID(r.TenantRef, r.Adapter, string(r.Scope), r.TargetRef)
}

func Open(c Config) (*Dispatcher, error) {
	if c.Workers == 0 {
		c.Workers = 2
	}
	if c.Failures == 0 {
		c.Failures = 5
	}
	cooldown, sweep := c.Cooldown.Std(), c.SweepInterval.Std()
	if cooldown == 0 {
		cooldown = 30 * time.Second
	}
	if sweep == 0 {
		sweep = time.Second
	}
	if c.Workers < 1 || c.Workers > 32 || c.Failures < 1 || cooldown < time.Millisecond || sweep < time.Millisecond || c.EnableApply && c.Journal == "" {
		return nil, errConfig
	}
	d := &Dispatcher{
		enabled: c.EnableApply, client: newClient(), failures: c.Failures, cooldown: cooldown,
		adapters: map[string]*adapter{}, actions: map[string]*action{}, active: map[string]*action{},
		queue: make(chan *action, 1024), stop: make(chan struct{}), idle: make(chan struct{}),
	}
	d.ctx, d.cancel = context.WithCancel(context.Background())
	close(d.idle)
	if err := d.configure(c); err != nil {
		return nil, errors.Join(err, d.Close())
	}
	if d.enabled {
		rows, err := d.log.open(c.Journal)
		if err != nil {
			return nil, errors.Join(err, d.Close())
		}
		var rebuild *adapter
		for id, r := range rows {
			a := d.adapters[r.Adapter]
			if a == nil || a.reversible != r.Reversible || !a.canRecover(r) {
				return nil, errors.Join(errConfig, d.Close())
			}
			// An unconfirmed Cloudflare apply must finish reconciliation
			// before expiry can turn it into a DELETE.
			if r.Adapter == "cloudflare" && r.Operation == "apply" && r.OperationID != "" && r.ItemID == "" && r.State == "applied" {
				r.State = "pending"
			}
			x := &action{r: r}
			d.actions[id] = x
			if r.State == "pending" || r.needsRetry() {
				x.restore = true
			} else if r.State != "applied" {
				continue
			}
			if r.Reversible || r.Adapter == "identity" {
				d.active[activeKey(r)] = x
			}
			if a.seed != nil && r.Operation == "apply" && r.ExpiresAt.After(time.Now()) {
				if err := a.seed(r); err != nil {
					return nil, errors.Join(err, d.Close())
				}
				rebuild = a
			}
		}
		// One atomic publication restores the entire active file.
		if rebuild != nil {
			ctx, stop := context.WithTimeout(context.Background(), 10*time.Second)
			err := rebuild.reconcile(ctx)
			stop()
			if err != nil {
				return nil, errors.Join(err, d.Close())
			}
		}
	}
	d.wg.Add(c.Workers + 1)
	for range c.Workers {
		go d.worker()
	}
	d.sweep()
	go func() {
		defer d.wg.Done()
		ticker := time.NewTicker(sweep)
		defer ticker.Stop()
		for {
			select {
			case <-d.stop:
				return
			case <-ticker.C:
				d.sweep()
			}
		}
	}()
	return d, nil
}

func (d *Dispatcher) enqueue(x *action) bool {
	if d.closed || x.busy || len(d.queue) == cap(d.queue) {
		return false
	}
	if d.pending == 0 {
		d.idle = make(chan struct{})
	}
	d.pending++
	x.busy = true
	d.queue <- x
	return true
}

// Submit only admits work. Disk sync and remote calls run on bounded workers.
func (d *Dispatcher) Submit(v enforce.DecisionRecord) error {
	switch v.Action {
	case enforce.ActionAllow, enforce.ActionChallenge, enforce.ActionDecoyIsolate:
		return nil
	case enforce.ActionBlock:
	default:
		return errors.New("invalid decision action")
	}
	if v.Degraded {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return errors.New("dispatcher closed")
	}
	now := time.Now().UTC()
	if !v.ExpiresAt.IsZero() && !v.ExpiresAt.After(now) {
		return errors.New("expired decision TTL")
	}
	base := Receipt{
		TenantRef: v.TenantRef, DecisionID: v.DecisionID, TargetRef: v.TargetRef,
		Scope: v.Scope, DetectorID: v.DetectorID, Action: v.Action, Operation: "apply",
		State: "pending", CreatedAt: now, UpdatedAt: now, ExpiresAt: v.ExpiresAt,
	}
	if !validReferences(base) {
		return errors.New("invalid remediation reference")
	}
	persistent := base.persistent()
	batch := make([]Receipt, 0, len(d.adapters))
	for name, a := range d.adapters {
		if (!persistent && !a.notifyOnly) || !a.accepts(v) {
			continue
		}
		r := base
		r.Adapter, r.Reversible = name, a.reversible
		r.ActionID = actionID(r)
		if d.actions[r.ActionID] != nil {
			continue
		}
		k := activeKey(r)
		if (a.reversible || name == "identity") && d.active[k] != nil {
			continue
		}
		batch = append(batch, r)
	}
	// Admission is atomic across adapters. Workers can only free capacity
	// while the submission lock is held.
	if len(d.actions)+len(batch) > maxActions || len(d.queue)+len(batch) > cap(d.queue) {
		return errors.New("remediation capacity exceeded")
	}
	for _, r := range batch {
		x := &action{r: r}
		d.enqueue(x)
		d.actions[r.ActionID] = x
		if r.Reversible || r.Adapter == "identity" {
			d.active[activeKey(r)] = x
		}
	}
	return nil
}

func (d *Dispatcher) OnAction(v enforce.DecisionRecord) {
	if err := d.Submit(v); err != nil {
		d.dropped.Add(1)
	}
}

func (d *Dispatcher) Dropped() uint64 { return d.dropped.Load() }

func (d *Dispatcher) CancelAndRevoke(tenant string, scope enforce.Scope, targetRef string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return
	}
	for _, x := range d.actions {
		if x.r.target() != (enforce.Target{Tenant: tenant, Scope: scope, Ref: targetRef}) {
			continue
		}
		if x.busy || x.r.Reversible && (x.r.State == "applied" || x.r.needsRetry()) {
			x.cancel = true
			if !x.busy && !x.r.needsRetry() {
				d.enqueue(x)
			}
		}
	}
}

func (d *Dispatcher) sweep() {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := time.Now()
	for id, x := range d.actions {
		if x.busy {
			continue
		}
		r := x.r
		expired := !r.ExpiresAt.IsZero() && !now.Before(r.ExpiresAt)
		if r.needsRetry() && !x.restore {
			if !now.Before(r.UpdatedAt.Add(d.cooldown)) {
				x.restore = true
				d.enqueue(x)
			}
			continue
		}
		if x.restore || r.Reversible && r.State == "applied" && (expired || x.cancel) {
			d.enqueue(x)
		} else if expired || (r.ExpiresAt.IsZero() && (r.State == "applied" || r.State == "canceled")) {
			delete(d.actions, id)
			if key := activeKey(r); d.active[key] == x {
				delete(d.active, key)
			}
		}
	}
}

func (d *Dispatcher) worker() {
	defer d.wg.Done()
	for x := range d.queue {
		d.mu.Lock()
		r, restore := x.r, x.restore
		x.restore = false
		d.mu.Unlock()
		for {
			r = d.execute(x, r, restore)
			d.mu.Lock()
			x.r = r
			if r.State == "applied" && r.Reversible && (x.cancel || !time.Now().Before(r.ExpiresAt)) {
				d.mu.Unlock()
				restore = false
				continue
			}
			keep := r.State == "applied" || r.needsRetry()
			if k := activeKey(r); !keep && d.active[k] == x {
				delete(d.active, k)
			}
			x.busy = false
			d.pending--
			if d.pending == 0 {
				close(d.idle)
			}
			d.mu.Unlock()
			break
		}
	}
}

func (d *Dispatcher) execute(x *action, r Receipt, restore bool) Receipt {
	a := d.adapters[r.Adapter]
	d.mu.Lock()
	cancel := x.cancel
	d.mu.Unlock()
	expired := !r.ExpiresAt.IsZero() && !time.Now().Before(r.ExpiresAt)
	revoke := r.Operation == "revoke" || r.State == "applied" && (cancel || expired)
	r.UpdatedAt = time.Now().UTC()
	r.LastError = ""
	switch {
	case !d.enabled:
		r.State = "canceled"
		r.Note = "dry run"
	case restore && !r.Reversible:
		// Unknown delivery outcome: never repeat an irreversible operation.
		r.State = "failed"
		r.LastError = "interrupted delivery; reconcile manually"
	case !revoke && !restore && (cancel || expired):
		r.State = "canceled"
		if expired {
			r.State = "expired"
		}
	default:
		if revoke && r.Operation != "revoke" {
			r.OperationID = ""
			r.Operation = "revoke"
		}
		r.State = "pending"
		r.Attempts++
		if d.log.write(r) != nil {
			d.failed.Add(1)
			r.State = "failed"
			r.LastError = errJournal.Error()
			return r
		}
		d.mu.Lock()
		cancel = x.cancel
		admitted := false
		if !cancel || revoke || restore {
			admitted = a.breaker.admit(time.Now())
		}
		probe := a.breaker.probe
		d.mu.Unlock()
		switch {
		case cancel && !revoke && !restore:
			r.State = "canceled"
		case !admitted:
			r.State = "failed"
			r.LastError = "circuit open"
		default:
			deadline := time.Now().Add(10 * time.Second)
			if !revoke && !restore && !r.ExpiresAt.IsZero() && r.ExpiresAt.Before(deadline) {
				deadline = r.ExpiresAt
			}
			ctx, stop := context.WithDeadline(d.ctx, deadline)
			err := a.execute(ctx, &r)
			stop()
			d.mu.Lock()
			a.breaker.finish(err == nil, probe, d.failures, d.cooldown)
			d.mu.Unlock()
			switch {
			case err != nil:
				r.State = "failed"
				r.LastError = err.Error()
			case r.State == "canceled":
			case revoke:
				r.State = "revoked"
				if expired {
					r.State = "expired"
				}
			default:
				r.State = "applied"
			}
		}
	}
	r.UpdatedAt = time.Now().UTC()
	if r.State == "failed" {
		d.failed.Add(1)
	}
	if d.log.write(r) != nil {
		d.failed.Add(1)
	}
	return r
}

// Wait reports cumulative failures since startup, including admission loss.
func (d *Dispatcher) Wait(ctx context.Context) error {
	d.mu.Lock()
	idle := d.idle
	d.mu.Unlock()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-idle:
	}
	d.log.mu.Lock()
	defer d.log.mu.Unlock()
	if d.log.err != nil {
		return d.log.err
	}
	if d.failed.Load() > 0 || d.dropped.Load() > 0 {
		return errors.New("one or more remediations failed or dropped")
	}
	return nil
}

func (d *Dispatcher) Close() error {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return nil
	}
	d.closed = true
	close(d.stop)
	close(d.queue)
	d.mu.Unlock()
	// Bound the network drain even if every queued destination stalls.
	timer := time.AfterFunc(10*time.Second, d.cancel)
	d.wg.Wait()
	timer.Stop()
	d.cancel()
	for _, a := range d.adapters {
		if a.close != nil {
			a.close()
		}
	}
	d.client.CloseIdleConnections()
	if d.log.f != nil {
		return errors.Join(d.log.err, d.log.f.Close())
	}
	return nil
}
