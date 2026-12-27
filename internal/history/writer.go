package history

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/0xauditx/trailglass/internal/config"
	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/rules"
)

const (
	SegmentBytes  = config.HistorySegmentBytes
	DefaultBytes  = config.DefaultHistoryBytes
	MaxBytes      = config.MaxHistoryBytes
	manifestLimit = 1 << 20
)

var filename = regexp.MustCompile(`^tg-budget-([0-9]{20})\.ndjson$`)

type Options struct {
	Dir           string
	MaxBytes      int64
	Templates     []string
	Rules         *rules.Snapshot
	RouteCapacity int
	PlanTTL       time.Duration
	Mode          enforce.Mode
}

type item struct {
	Event
	pack *rules.Snapshot
	mode enforce.Mode
}

type Writer struct {
	key       [32]byte
	start     time.Time
	templates map[string]bool
	queue     chan item
	mu        sync.Mutex
	closed    bool
	sequence  uint64
	dropped   atomic.Uint64
	done      chan struct{}
	err       error
}

func (w *Writer) Drop()           { w.dropped.Add(1) }
func (w *Writer) Dropped() uint64 { return w.dropped.Load() }

// Serialize the clock read and enqueue only. Neither disk I/O nor the
// consumer ever holds mu. A full queue cannot stall an admission.
func (w *Writer) offer(i item) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		w.Drop()
		return
	}
	now := time.Now()
	i.At, i.Monotonic = now.UTC(), now.Sub(w.start)
	w.sequence++
	i.Sequence = w.sequence
	select {
	case w.queue <- i:
	default:
		w.Drop()
	}
}

func (w *Writer) Close() error {
	w.mu.Lock()
	if !w.closed {
		w.closed = true
		close(w.queue)
	}
	w.mu.Unlock()
	<-w.done
	return w.err
}

type segment struct {
	path string
	size int64
}

type sink struct {
	dir                       *os.File
	header                    Header
	headerSize                int
	current                   *os.File
	buf                       *bufio.Writer
	size, limit, segmentLimit int64
	index                     uint64
	retained                  []segment
	retainedBytes             int64
	manifest                  Manifest
	manifestSize              int
}

func Open(o Options) (*Writer, error) {
	if o.RouteCapacity == 0 {
		o.RouteCapacity = 4096
	}
	if o.MaxBytes == 0 {
		o.MaxBytes = DefaultBytes
	}
	if o.Dir == "" || o.MaxBytes < SegmentBytes || o.MaxBytes > MaxBytes || o.Rules == nil || !o.Mode.Valid() || o.PlanTTL <= 0 {
		return nil, ErrInvalid
	}
	w := &Writer{templates: make(map[string]bool), start: time.Now(), queue: make(chan item, 4096), done: make(chan struct{})}
	rand.Read(w.key[:])
	for _, t := range o.Templates {
		if !safeRoute(t) {
			return nil, ErrInvalid
		}
		w.templates[t] = true
	}
	// Reserve space for the sidecar and its atomic replacement. The inline
	// mapping is authoritative even after the bounded index fills up.
	s := &sink{limit: o.MaxBytes - 2*manifestLimit, manifest: Manifest{Version: Version, Routes: map[string]Mapping{}},
		header: Header{Type: CaptureHeader, Version: Version, InstanceID: rand.Text(), KeyEpoch: rand.Text(), Mode: o.Mode,
			RulesHash: o.Rules.Hash(), D10: Project(o.Rules), RouteCapacity: o.RouteCapacity, PlanTTL: o.PlanTTL, Started: w.start.UTC()}}
	s.segmentLimit = min(SegmentBytes, s.limit)
	if !s.header.valid() {
		return nil, ErrInvalid
	}
	dir := filepath.Clean(o.Dir)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	s.dir = f
	if err = s.init(); err != nil {
		return nil, errors.Join(err, s.closeFile(), f.Close())
	}
	go w.run(s)
	return w, nil
}

func (s *sink) init() error {
	st, err := s.dir.Stat()
	if err != nil {
		return err
	}
	if st.Mode().Perm() != 0700 {
		return errors.New("budget history requires a private directory (0700)")
	}
	if err = syscall.Flock(int(s.dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return err
	}
	entries, err := os.ReadDir(s.dir.Name())
	if err != nil {
		return err
	}
	for _, e := range entries {
		m := filename.FindStringSubmatch(e.Name())
		if m == nil && e.Name() != "routes.json" {
			continue
		}
		st, err := e.Info()
		if err != nil {
			return err
		}
		if st.Mode() != 0600 {
			return ErrInvalid
		}
		name := filepath.Join(s.dir.Name(), e.Name())
		if m == nil {
			s.manifest, err = readManifest(name)
			if err != nil {
				return err
			}
			s.manifestSize = int(st.Size())
			continue
		}
		s.index, err = strconv.ParseUint(m[1], 10, 64)
		if err != nil || st.Size() > SegmentBytes {
			return ErrInvalid
		}
		s.retained = append(s.retained, segment{name, st.Size()})
		s.retainedBytes += st.Size()
	}
	if err = s.publish(); err != nil {
		return err
	}
	return s.openSegment()
}

func (s *sink) publish() error {
	f, err := os.OpenFile(filepath.Join(s.dir.Name(), ".routes-"+rand.Text()), os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	err = json.NewEncoder(f).Encode(s.manifest)
	if err == nil {
		err = f.Sync()
	}
	err = errors.Join(err, f.Close())
	if err == nil {
		err = os.Rename(f.Name(), filepath.Join(s.dir.Name(), "routes.json"))
	}
	if err != nil {
		return errors.Join(err, os.Remove(f.Name()))
	}
	return nil
}

func (s *sink) makeRoom(n int64) error {
	for s.retainedBytes+s.size+n > s.limit {
		if len(s.retained) == 0 {
			return ErrInvalid
		}
		oldest := s.retained[0]
		// A matching filename alone is insufficient authority to prune a file.
		f, err := openRead(oldest.path, SegmentBytes)
		if err != nil {
			return err
		}
		_, err = readHeader(bufio.NewScanner(f))
		if err = errors.Join(err, f.Close()); err != nil {
			return err
		}
		if err := os.Remove(oldest.path); err != nil {
			return err
		}
		s.retainedBytes -= oldest.size
		s.retained = s.retained[1:]
	}
	return nil
}

// A fixed length header allows sealing with the final sequence and
// cumulative loss count without buffering or duplicating an entire segment.
func (s *sink) writeHeader() error {
	b, err := json.Marshal(s.header)
	if err != nil {
		return err
	}
	if !s.header.Sealed {
		s.headerSize = len(b) + 48
		if err = s.makeRoom(int64(s.headerSize)); err != nil {
			return err
		}
		s.size = int64(s.headerSize)
	}
	b = append(b, bytes.Repeat([]byte{' '}, s.headerSize-len(b)-1)...)
	b = append(b, '\n')
	if s.header.Sealed {
		_, err = s.current.WriteAt(b, 0)
	} else {
		_, err = s.current.Write(b)
	}
	return err
}

func (s *sink) openSegment() error {
	s.index++
	name := filepath.Join(s.dir.Name(), fmt.Sprintf("tg-budget-%020d.ndjson", s.index))
	f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	s.current = f
	s.buf = bufio.NewWriterSize(f, 64<<10)
	s.header.Segment++
	s.header.Sealed = false
	s.size = 0
	return s.writeHeader()
}

func (s *sink) closeFile() error {
	if s.current == nil {
		return nil
	}
	err := s.current.Close()
	s.current = nil
	return err
}

func (s *sink) seal(drops uint64) error {
	if err := s.buf.Flush(); err != nil {
		return err
	}
	s.header.Sealed = true
	s.header.Dropped = drops
	if err := s.writeHeader(); err != nil {
		return err
	}
	if err := s.current.Sync(); err != nil {
		return err
	}
	s.retained = append(s.retained, segment{s.current.Name(), s.size})
	s.retainedBytes += s.size
	if err := s.closeFile(); err != nil {
		return err
	}
	return s.publish()
}

func (s *sink) append(i item, drops uint64) error {
	b, err := json.Marshal(i.Event)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	n := int64(len(b))
	changed := i.pack != nil && (i.pack.Hash() != s.header.RulesHash || i.mode != s.header.Mode)
	if changed || s.size+n > s.segmentLimit {
		if err = s.seal(drops); err != nil {
			return err
		}
		if changed {
			s.header.D10, s.header.RulesHash, s.header.Mode = Project(i.pack), i.pack.Hash(), i.mode
			if !s.header.valid() {
				return ErrInvalid
			}
		}
		if err = s.openSegment(); err != nil {
			return err
		}
	}
	if err = s.makeRoom(n); err != nil {
		return err
	}
	if _, err = s.buf.Write(b); err != nil {
		return err
	}
	s.size += n
	s.header.LastSequence = i.Sequence
	if r := i.Request; r != nil && s.manifestSize+len(b)+128 < manifestLimit {
		if _, exists := s.manifest.Routes[r.RouteID]; !exists {
			s.manifest.Routes[r.RouteID] = r.Mapping
			s.manifestSize += len(b)
		}
	}
	return nil
}

func (w *Writer) run(s *sink) {
	defer close(w.done)
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
drain:
	for {
		select {
		case <-tick.C:
			// Make low-volume live histories visible before shutdown. Only
			// a seal is eligible for a complete review.
			if w.err == nil {
				w.err = s.buf.Flush()
			}
		case i, ok := <-w.queue:
			if !ok {
				break drain
			}
			if w.err == nil {
				w.err = s.append(i, w.Dropped())
			}
			if w.err != nil {
				w.Drop()
			}
		}
	}
	if w.err == nil {
		w.err = s.seal(w.Dropped())
	}
	w.err = errors.Join(w.err, s.closeFile(), s.dir.Close())
}
