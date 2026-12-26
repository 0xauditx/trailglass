package store

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

type KeySet struct {
	Version               int
	ActiveKeyID           string
	NetworkKey            []byte
	PoWKey                []byte
	HoneySignKey          []byte
	HoneyRefKey           []byte
	PreviousPoWKeys       [][]byte
	PreviousHoneySignKeys map[string][]byte
	CreatedAt             time.Time
}

func EphemeralKeys() KeySet {
	random := func() []byte {
		b := make([]byte, 32)
		rand.Read(b) // Go 1.24 terminates the process on entropy failure.
		return b
	}
	return KeySet{
		Version: 1, ActiveKeyID: hex.EncodeToString(random()[:16]), CreatedAt: time.Now().UTC(),
		NetworkKey: random(), PoWKey: random(), HoneySignKey: random(), HoneyRefKey: random(),
	}
}

func (k KeySet) valid() bool {
	if k.Version != 1 || k.ActiveKeyID == "" || k.CreatedAt.IsZero() {
		return false
	}
	for _, key := range [][]byte{k.NetworkKey, k.PoWKey, k.HoneySignKey, k.HoneyRefKey} {
		if len(key) < 32 {
			return false
		}
	}
	for _, key := range k.PreviousPoWKeys {
		if len(key) < 32 {
			return false
		}
	}
	for id, key := range k.PreviousHoneySignKeys {
		if id == "" || id == k.ActiveKeyID || len(key) < 32 {
			return false
		}
	}
	return true
}

// readPrivate checks the opened inode, including on a concurrent path change.
func readPrivate(path string, dst any) (err error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if st.Mode() != 0600 {
		return errors.New("expected regular store file with mode 0600")
	}
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	if err = dec.Decode(dst); err != nil {
		return err
	}
	if dec.Decode(new(any)) != io.EOF {
		return errors.New("invalid trailing store data")
	}
	return nil
}

// Caller serializes publication. CreateTemp opens with O_CREATE|O_EXCL.
func publish(path string, value any) (err error) {
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, dir.Close()) }()
	f, err := os.CreateTemp(dir.Name(), ".trailglass-*")
	if err != nil {
		return err
	}
	name := f.Name()
	defer func() {
		if name != "" {
			err = errors.Join(err, os.Remove(name))
		}
	}()
	if err = f.Chmod(0600); err == nil {
		err = json.NewEncoder(f).Encode(value)
	}
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	if err = os.Rename(name, path); err != nil {
		return err
	}
	name = ""
	return dir.Sync()
}

// LoadOrCreateKeys serializes the existence check and rename across processes.
// Shared volumes must support advisory locks, atomic rename and directory sync.
func LoadOrCreateKeys(path string) (keys KeySet, err error) {
	dir := filepath.Dir(path)
	if err = os.MkdirAll(dir, 0700); err != nil {
		return KeySet{}, err
	}
	lock, err := os.Open(dir)
	if err != nil {
		return KeySet{}, err
	}
	defer func() { err = errors.Join(err, lock.Close()) }()
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return KeySet{}, err
	}
	err = readPrivate(path, &keys)
	if errors.Is(err, os.ErrNotExist) {
		keys = EphemeralKeys()
		if err = publish(path, keys); err != nil {
			return KeySet{}, err
		}
		return keys, nil
	}
	if err != nil {
		return KeySet{}, err
	}
	if !keys.valid() {
		return KeySet{}, errors.New("invalid key set")
	}
	return keys, nil
}
