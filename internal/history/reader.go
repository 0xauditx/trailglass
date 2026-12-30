package history

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/0xauditx/trailglass/internal/config"
	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/rules"
)

func validRef(v string) bool {
	if len(v) != 64 {
		return false
	}
	var dst [32]byte
	_, err := hex.Decode(dst[:], []byte(v))
	return err == nil
}

func validLimits(l rules.Limits, defaults bool) bool {
	// Only the in-memory one-record shortcut has no separate warning level.
	oneRecord := defaults && l.ChallengeRecords == 1 && l.BlockRecords == 1
	return l.ChallengePages > 0 && l.ChallengePages < l.BlockPages && l.BlockPages <= 1_000_000 &&
		l.ChallengeRecords > 0 && (l.ChallengeRecords < l.BlockRecords || oneRecord) && l.BlockRecords <= 1_000_000_000 &&
		(l.ChallengeBytes == 0 && l.BlockBytes == 0 || l.ChallengeBytes > 0 && l.ChallengeBytes < l.BlockBytes)
}

func (h Header) valid() bool {
	p := h.D10
	if h.Version != Version || h.Type != CaptureHeader || h.InstanceID == "" || h.KeyEpoch == "" || !h.Mode.Valid() ||
		!validRef(h.RulesHash) || !validRef(p.CollectionHash) || !validRef(p.ExemptionHash) || h.Started.IsZero() ||
		h.RouteCapacity < 1 || h.RouteCapacity > 1<<20 || h.PlanTTL < time.Millisecond || h.PlanTTL > 24*time.Hour || p.Window < time.Second || p.Window > 24*time.Hour ||
		p.GraphQLMaxAliases < 1 || p.GraphQLMaxAliases > 4096 || p.MaxInflight < 1 || p.MaxInflight > 4096 ||
		p.APIWarning != "pow" && p.APIWarning != "observe" || p.BlockScope != "identity" && p.BlockScope != "route" ||
		!validLimits(p.Limits, true) || len(p.Overrides) > 1024 {
		return false
	}
	seen := map[string]bool{}
	for _, o := range p.Overrides {
		if !safeRoute(o.PathPrefix) || !validLimits(o.Limits, false) || seen[o.PathPrefix] {
			return false
		}
		seen[o.PathPrefix] = true
	}
	return true
}

func (m Mapping) valid() bool {
	return m.Source == Unmapped && m.Route == Unmapped || (m.Source == Template || m.Source == Override) && safeRoute(m.Route)
}

func (e Event) valid() bool {
	if !validOutcome(e.Outcome) || e.Sequence == 0 || !validRef(e.RequestID) || e.At.IsZero() || e.Monotonic < 0 || e.Records < 0 ||
		(e.Type == RequestAdmit) != (e.Request != nil) || (e.Type == ResponseObserve) != (e.Response != nil) {
		return false
	}
	if e.Type == RequestAdmit || e.Type == LedgerReserve {
		switch e.Action {
		case enforce.ActionAllow, enforce.ActionBlock, enforce.ActionChallenge, enforce.ActionDecoyIsolate:
		default:
			return false
		}
	}
	switch e.Type {
	case RequestAdmit:
		r := e.Request
		return (r.Scope == enforce.Session || r.Scope == enforce.FingerprintNet || r.Scope == enforce.ScopeCredential) &&
			validRef(r.RouteID) && validRef(r.Client) && r.Mapping.valid() && (r.PaginationStep == "" || validRef(r.PaginationStep)) &&
			(r.Method == "GET" || r.Method == "POST" || r.Method == "other") && r.PageSize >= 0 && r.GraphQLAliases >= 0
	case LedgerReserve, LedgerSettle:
		return true
	case ResponseObserve:
		r := e.Response
		return r.Records >= 0 && r.Bytes >= 0 && (r.Status == 0 || r.Status >= 100 && r.Status <= 999)
	}
	return false
}

func decode(b []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if !config.ValidJSONFields(b) || d.Decode(v) != nil || d.Decode(new(any)) != io.EOF {
		return ErrInvalid
	}
	return nil
}

func openRead(name string, limit int64) (*os.File, error) {
	f, err := os.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > limit {
		return nil, errors.Join(ErrInvalid, err, f.Close())
	}
	return f, nil
}

func readManifest(name string) (m Manifest, err error) {
	f, err := openRead(name, manifestLimit)
	if err != nil {
		return m, err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	b, err := io.ReadAll(io.LimitReader(f, manifestLimit+1))
	if err != nil {
		return m, err
	}
	if len(b) > manifestLimit || decode(b, &m) != nil || m.Version != Version || m.Routes == nil {
		return m, ErrInvalid
	}
	for id, mapping := range m.Routes {
		if !validRef(id) || !mapping.valid() {
			return m, ErrInvalid
		}
	}
	return m, nil
}

// Read streams sealed or live segments in writer order. A custom manifest
// may supply operator-known mappings, never a replacement bucket ID.
func Read(dir, routes string, header func(Header), visit func(Event) error) error {
	st, err := os.Lstat(filepath.Clean(dir))
	if err != nil {
		return err
	}
	if !st.IsDir() {
		return ErrInvalid
	}
	custom := routes != ""
	if !custom {
		routes = filepath.Join(dir, "routes.json")
	}
	manifest, err := readManifest(routes)
	if !custom && errors.Is(err, os.ErrNotExist) {
		return ErrInvalid
	}
	if err != nil {
		return err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	found := false
	for _, entry := range entries {
		if !filename.MatchString(entry.Name()) {
			continue
		}
		found = true
		err = readSegment(filepath.Join(dir, entry.Name()), header, func(e Event) error {
			if r := e.Request; r != nil && custom {
				if m, ok := manifest.Routes[r.RouteID]; ok {
					r.Mapping = m
				}
			}
			return visit(e)
		})
		if err != nil {
			return err
		}
	}
	if !found {
		return ErrInvalid
	}
	return nil
}

func readHeader(scan *bufio.Scanner) (Header, error) {
	scan.Buffer(nil, 8<<20)
	var h Header
	if !scan.Scan() {
		if err := scan.Err(); err != nil && !errors.Is(err, bufio.ErrTooLong) {
			return h, err
		}
		return h, ErrInvalid
	}
	if decode(scan.Bytes(), &h) != nil || !h.valid() || h.Segment == 0 {
		return h, ErrInvalid
	}
	if h.D10.InspectionVersion == "" {
		h.D10.InspectionVersion = "1"
	}
	return h, nil
}

func readSegment(name string, header func(Header), visit func(Event) error) (err error) {
	f, err := openRead(name, SegmentBytes)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	scan := bufio.NewScanner(io.LimitReader(f, SegmentBytes+1))
	h, err := readHeader(scan)
	if err != nil {
		return err
	}
	header(h)
	for scan.Scan() {
		var e Event
		if len(scan.Bytes()) > 16384 || decode(scan.Bytes(), &e) != nil || !e.valid() {
			return ErrInvalid
		}
		if err = visit(e); err != nil {
			return err
		}
	}
	if errors.Is(scan.Err(), bufio.ErrTooLong) {
		return ErrInvalid
	}
	return scan.Err()
}
