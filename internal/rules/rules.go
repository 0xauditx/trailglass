// Package rules compiles data-only rule packs into read-only snapshots.
// Overrides replace whole files. Publish a new snapshot only after Load succeeds.
package rules

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/0xauditx/trailglass/internal/fingerprint"
	embedded "github.com/0xauditx/trailglass/rules"
)

const maxFileBytes = 1 << 20

type Snapshot struct {
	version, hash string
	profiles      []fingerprint.Profile
	behaviors     Behaviors
	decoys        []Decoy
}

func (s *Snapshot) Version() string                 { return s.version }
func (s *Snapshot) Hash() string                    { return s.hash }
func (s *Snapshot) Profiles() []fingerprint.Profile { return slices.Clone(s.profiles) }
func (s *Snapshot) Behaviors() Behaviors {
	b := s.DetectorRules()
	b.Exemptions = slices.Clone(s.behaviors.Exemptions)
	for i := range b.Exemptions {
		x := &b.Exemptions[i]
		x.Methods = slices.Clone(x.Methods)
		x.Paths = slices.Clone(x.Paths)
		x.SourceCIDRs = slices.Clone(x.SourceCIDRs)
		x.WorkloadClasses = slices.Clone(x.WorkloadClasses)
		x.Detectors = slices.Clone(x.Detectors)
	}
	return b
}

// DetectorRules omits the edge-only predicates from per-request worker copies.
func (s *Snapshot) DetectorRules() Behaviors {
	b := s.behaviors
	b.Exemptions = nil
	b.ExfilBudget.CollectionKeys = slices.Clone(b.ExfilBudget.CollectionKeys)
	b.ExfilBudget.SensitiveKeys = slices.Clone(b.ExfilBudget.SensitiveKeys)
	b.ExfilBudget.RouteOverrides = slices.Clone(b.ExfilBudget.RouteOverrides)
	return b
}

// WithBudgetDefaults overlays validated Shield flags on a private copy.
// Keep file validation, per-route overrides and the original snapshot intact.
func (s Snapshot) WithBudgetDefaults(api bool, records int, window Window) *Snapshot {
	e := &s.behaviors.ExfilBudget
	before := *e
	if api {
		e.BlockScope, e.APIWarning = "route", "observe"
	}
	if records > 0 {
		e.ChallengeRecords, e.BlockRecords = max(1, records/2), records
	}
	if window > 0 {
		e.Window = window
	}
	if e.Limits != before.Limits || e.Window != before.Window || e.APIWarning != before.APIWarning || e.BlockScope != before.BlockScope {
		sum := sha256.Sum256([]byte(fmt.Sprintf("%s/%s/%s/%d/%d/%d", s.hash, e.BlockScope, e.APIWarning, e.Window, e.ChallengeRecords, e.BlockRecords)))
		s.hash = hex.EncodeToString(sum[:])
	}
	return &s
}

// Decoys excludes simulated writes unless the caller explicitly opts in.
func (s *Snapshot) Decoys(includeSimulatedWrites bool) []Decoy {
	var out []Decoy
	for _, d := range s.decoys {
		if d.SimulatedWrite && !includeSimulatedWrites {
			continue
		}
		d.Methods = slices.Clone(d.Methods)
		out = append(out, d)
	}
	return out
}

type metadata struct {
	Version     string `json:"version"`
	Description string `json:"description"`
}

var filenames = [...]string{"behaviors.json", "decoys.json", "fingerprints.json"}

// Load pins the override directory while reading it. Even a concurrent
// replacement of a directory entry cannot redirect os.Root outside the tree.
func Load(overrideDir string) (snapshot *Snapshot, err error) {
	if overrideDir == "" {
		return Compile(embedded.Builtin)
	}
	dir := filepath.Clean(overrideDir)
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, errors.New("expected a directory, not a symlink or file")
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer func() {
		if e := root.Close(); e != nil {
			snapshot = nil
			err = errors.Join(err, e)
		}
	}()
	return compile(embedded.Builtin, root.FS())
}

// Compile requires a complete set of three packs in the filesystem root.
func Compile(fsys fs.FS) (*Snapshot, error) { return compile(fsys, nil) }

func compile(base, overrides fs.FS) (*Snapshot, error) {
	files := make(map[string][]byte)
	if err := readFiles(base, files); err != nil {
		return nil, err
	}
	if overrides != nil {
		if err := readFiles(overrides, files); err != nil {
			return nil, err
		}
	}
	var fp struct {
		metadata
		Profiles []fingerprint.Profile `json:"profiles"`
	}
	var decoys struct {
		metadata
		Routes []Decoy `json:"routes"`
	}
	var behavior struct {
		metadata
		Behaviors
	}
	hash := sha256.New()
	for i, dst := range []any{&behavior, &decoys, &fp} {
		name := filenames[i]
		data, ok := files[name]
		if !ok {
			return nil, fmt.Errorf("missing %s", name)
		}
		if err := decode(data, dst); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		// Hash the effective file bytes in lexical filename order.
		hash.Write(data)
	}
	if fp.Version != "2.0" || decoys.Version != fp.Version || behavior.Version != fp.Version {
		return nil, errors.New("unsupported or inconsistent pack version")
	}
	if err := validateProfiles(fp.Profiles); err != nil {
		return nil, err
	}
	if err := behavior.Behaviors.validate(); err != nil {
		return nil, err
	}
	if err := validateDecoys(decoys.Routes); err != nil {
		return nil, err
	}
	return &Snapshot{version: fp.Version, hash: hex.EncodeToString(hash.Sum(nil)), profiles: fp.Profiles, behaviors: behavior.Behaviors, decoys: decoys.Routes}, nil
}

func readFiles(fsys fs.FS, files map[string][]byte) error {
	if fsys == nil {
		return errors.New("missing rule filesystem")
	}
	entries, err := fs.ReadDir(fsys, ".")
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name := entry.Name()
		if entry.Type()&fs.ModeSymlink != 0 {
			return fmt.Errorf("symlink %q", name)
		}
		if !strings.HasSuffix(name, ".json") {
			continue
		}
		if !slices.Contains(filenames[:], name) {
			return fmt.Errorf("unknown pack %q", name)
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() || info.Size() > maxFileBytes {
			return fmt.Errorf("non-regular or oversized pack %s", name)
		}
		data, err := readFile(fsys, name)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		files[name] = data
	}
	return nil
}

func readFile(fsys fs.FS, name string) ([]byte, error) {
	f, err := fsys.Open(name)
	if err != nil {
		return nil, err
	}
	data, readErr := io.ReadAll(io.LimitReader(f, maxFileBytes+1))
	if err := errors.Join(readErr, f.Close()); err != nil {
		return nil, err
	}
	if len(data) > maxFileBytes {
		return nil, errors.New("pack exceeds 1 MiB")
	}
	return data, nil
}

func decode(data []byte, dst any) error {
	if !utf8.Valid(data) {
		return errors.New("invalid UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := checkValue(dec, 0); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing JSON data")
	}
	dec = json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	return dec.Decode(dst)
}

// encoding/json otherwise accepts null for scalars, folds field names and
// silently allows the last occurrence of a duplicate key to win.
func checkValue(dec *json.Decoder, depth int) error {
	if depth > 8 {
		return errors.New("excessive nesting")
	}
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if tok == nil {
		return errors.New("null value")
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	seen := map[string]bool{}
	for dec.More() {
		if delim == '{' {
			key, err := dec.Token()
			if err != nil {
				return err
			}
			name, ok := key.(string)
			if !ok || !identifier(name) || seen[name] {
				return fmt.Errorf("invalid or duplicate field %q", name)
			}
			seen[name] = true
		}
		if err := checkValue(dec, depth+1); err != nil {
			return err
		}
	}
	_, err = dec.Token()
	return err
}
