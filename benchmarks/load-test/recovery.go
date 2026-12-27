package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"sync"
	"testing/fstest"
	"time"

	"github.com/0xauditx/trailglass/internal/live"
	"github.com/0xauditx/trailglass/internal/rules"
	embedded "github.com/0xauditx/trailglass/rules"
)

// Use the production compiler, including its one-second minimum window.
func recoveryRules(window time.Duration) (*rules.Snapshot, error) {
	files := fstest.MapFS{}
	for _, name := range []string{"behaviors.json", "decoys.json", "fingerprints.json"} {
		data, err := embedded.Builtin.ReadFile(name)
		if err != nil {
			return nil, err
		}
		files[name] = &fstest.MapFile{Data: data}
	}
	var doc map[string]json.RawMessage
	var budget map[string]json.RawMessage
	if err := json.Unmarshal(files["behaviors.json"].Data, &doc); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(doc["d10_exfil_budget"], &budget); err != nil {
		return nil, err
	}
	budget["window"] = json.RawMessage(strconv.Quote(window.String()))
	budget["block_scope"] = json.RawMessage(`"route"`)
	budget["api_warning"] = json.RawMessage(`"observe"`)
	budget["challenge_records"] = json.RawMessage(strconv.Itoa(customers / 2))
	budget["block_records"] = json.RawMessage(strconv.Itoa(customers))
	var err error
	doc["d10_exfil_budget"], err = json.Marshal(budget)
	if err != nil {
		return nil, err
	}
	files["behaviors.json"].Data, err = json.Marshal(doc)
	if err != nil {
		return nil, err
	}
	return rules.Compile(files)
}

type recoveryFlow struct {
	Credential, Route       string
	OK, Limited, OriginHits uint64
}

type recoveryReport struct {
	Window                                                    string
	Flows                                                     [3]recoveryFlow
	Recoveries                                                uint64
	ActiveBlocks                                              int
	Degraded, StoreErrors, SettlementErrors, ObservationDrops uint64

	mu                         sync.Mutex
	lastExport, previousExport time.Time
	previous                   [3]uint64
}

func newRecoveryReport(window time.Duration) *recoveryReport {
	return &recoveryReport{Window: window.String(), Flows: [3]recoveryFlow{
		{Credential: "drainer", Route: "/api/customers"},
		{Credential: "drainer", Route: "/api/orders"},
		{Credential: "peer", Route: "/api/customers"},
	}}
}

var singleRecord = []byte(`[{"id":1}]`)

func (r *recoveryReport) origin(export []byte) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		for i := range r.Flows {
			f := &r.Flows[i]
			if req.URL.Path != f.Route || req.Header.Get("X-API-Key") != f.Credential {
				continue
			}
			r.mu.Lock()
			f.OriginHits++
			if i == 0 {
				r.previousExport, r.lastExport = r.lastExport, time.Now()
			}
			r.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			if i == 0 {
				w.Write(export)
			} else {
				w.Write(singleRecord)
			}
			return
		}
		http.NotFound(w, req)
	})
}

// Charge a full window in one request. Concurrent copies reserve the same
// declared page size, so even a pending export leaves no unreserved records.
func (r *recoveryReport) request(ctx context.Context, client *http.Client, base string, index int, export []byte, window time.Duration) error {
	f := &r.Flows[index]
	url, want := base+f.Route, singleRecord
	if index == 0 {
		url += "?limit=" + strconv.Itoa(customers)
		want = export
	}
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("X-API-Key", f.Credential)
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, int64(len(export)+1)))
	if err = errors.Join(err, resp.Body.Close()); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	switch resp.StatusCode {
	case http.StatusOK:
		if !bytes.Equal(body, want) {
			return errors.New("incorrect export payload")
		}
		if index == 0 {
			if f.OK > 0 {
				// Compare actual origin arrivals. Client completion order can
				// vary when several requests race at the window boundary.
				if gap := r.lastExport.Sub(r.previousExport); gap < window || gap >= 2*window {
					return errors.New("early recovery or skipped budget window")
				}
				if f.Limited == r.previous[0] || r.Flows[1].OK == r.previous[1] || r.Flows[2].OK == r.previous[2] {
					return errors.New("missing route denial or isolation traffic between exports")
				}
				r.Recoveries++
			}
			r.previous = [3]uint64{f.Limited, r.Flows[1].OK, r.Flows[2].OK}
		}
		f.OK++
	case http.StatusTooManyRequests:
		retry, err := strconv.Atoi(resp.Header.Get("Retry-After"))
		if index != 0 || err != nil || retry < 1 || retry > int((window+time.Second-1)/time.Second) ||
			resp.Header.Get("X-Trailglass-Budget-Scope") != "route" || resp.Header.Get("X-Trailglass-Budget-Unit") != "records" ||
			resp.Header.Get("X-Trailglass-Challenge") != "" {
			return fmt.Errorf("unexpected 429 for %s %s or invalid budget headers", f.Credential, f.Route)
		}
		f.Limited++
	default:
		return fmt.Errorf("unexpected HTTP %d for %s %s", resp.StatusCode, f.Credential, f.Route)
	}
	return nil
}

func (r *recoveryReport) traffic(o options, client *http.Client, base string, export []byte) error {
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	var wg sync.WaitGroup
	end := time.Now().Add(o.duration)
	// Stop scheduling control requests at the deadline, letting in-flight
	// requests finish under the client's normal timeout.
	schedule, stop := context.WithDeadline(ctx, end)
	defer stop()
	for worker := range o.concurrency {
		wg.Add(1)
		go func() {
			defer wg.Done()
			index := 0
			var pace *time.Ticker
			if worker < 2 {
				// One worker per control, well below its own record ceiling.
				index = worker + 1
				pace = time.NewTicker(o.budgetWindow / 8)
				defer pace.Stop()
			}
			for schedule.Err() == nil && time.Now().Before(end) {
				if err := r.request(ctx, client, base, index, export, o.budgetWindow); err != nil {
					cancel(err)
					return
				}
				if pace != nil {
					select {
					case <-schedule.Done():
						return
					case <-pace.C:
					}
				}
			}
		}()
	}
	wg.Wait()
	if err := context.Cause(ctx); err != nil {
		return err
	}
	if end.Sub(r.lastExport) >= 2*o.budgetWindow {
		return errors.New("missing recovery at the end of the workload")
	}
	return nil
}

func (r *recoveryReport) verify(s live.LiveSnapshot) error {
	c := s.Counters
	r.ActiveBlocks, r.Degraded = len(s.ActiveBlocks), s.Degraded
	r.StoreErrors, r.SettlementErrors, r.ObservationDrops = c["store_errors"], c["d10_settlement_errors"], c["observation_drops"]
	if r.ActiveBlocks != 0 || r.Degraded != 0 || r.StoreErrors != 0 || r.SettlementErrors != 0 ||
		r.ObservationDrops != 0 || c["store_sync_error"] != 0 || c["d10_identity_blocks"] != 0 {
		return fmt.Errorf("active_blocks=%d degraded=%d store_errors=%d sync_error=%d settlement_errors=%d observation_drops=%d identity_blocks=%d",
			r.ActiveBlocks, r.Degraded, r.StoreErrors, c["store_sync_error"], r.SettlementErrors, r.ObservationDrops, c["d10_identity_blocks"])
	}
	if r.Recoveries < 3 {
		return fmt.Errorf("verified only %d full limit-and-recovery cycles, need at least 3", r.Recoveries)
	}
	for _, f := range r.Flows {
		if f.OK == 0 || f.OriginHits != f.OK {
			return fmt.Errorf("%s %s: %d origin hits for %d successes", f.Credential, f.Route, f.OriginHits, f.OK)
		}
	}
	drainer := r.Flows[0]
	controls := r.Flows[1].OK + r.Flows[2].OK
	if c["d10_route_denials"] != drainer.Limited || c["d10_budget_reached"] != drainer.OK ||
		c["d10_responses"] != drainer.OK+controls || c["d10_records_inspected"] != drainer.OK*customers+controls {
		return fmt.Errorf("D10 mismatch: %d route denials, %d budgets reached, %d responses, %d records",
			c["d10_route_denials"], c["d10_budget_reached"], c["d10_responses"], c["d10_records_inspected"])
	}
	return nil
}

func (out report) printRecovery() {
	r := out.Recovery
	fmt.Printf("%s/%s · %s · %s store · %s · %d clients\n\n",
		out.OS, out.Arch, out.GoVersion, out.Store, out.Duration, out.Concurrency)
	fmt.Printf("Enforce · block_scope=route · api_warning=observe · %d records per %s window\n\n", customers, r.Window)
	fmt.Println("| Credential | Route | Requests | HTTP 200 | HTTP 429 | Origin hits |")
	fmt.Println("|:--|:--|--:|--:|--:|--:|")
	for _, f := range r.Flows {
		fmt.Printf("| %s | %s | %d | %d | %d | %d |\n", f.Credential, f.Route, f.OK+f.Limited, f.OK, f.Limited, f.OriginHits)
	}
	fmt.Printf("\n%d full limit-and-recovery cycles · %d denied requests reached origin · 100%% control success\n\n",
		r.Recoveries, r.Flows[0].OriginHits-r.Flows[0].OK)
	fmt.Printf("ActiveBlocks=%d · Degraded=%d · store_errors=%d · settlement_errors=%d · observation_drops=%d\n",
		r.ActiveBlocks, r.Degraded, r.StoreErrors, r.SettlementErrors, r.ObservationDrops)
}
