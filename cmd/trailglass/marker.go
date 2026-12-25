package main

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/0xauditx/trailglass/internal/event"
	"github.com/0xauditx/trailglass/pkg/marker"
)

type keySet struct {
	Active    string            `json:"active_key_id"`
	Signing   map[string][]byte `json:"signing_keys"`
	Reference []byte            `json:"reference_key"`
}

func markers(op string, args []string) error {
	f := flags("marker " + op)
	path := f.String("key-file", "", "local JSON keyset")
	tenant := f.String("tenant", "", "tenant ID")
	purpose := f.String("purpose", "", "purpose ID")
	var generate bool
	var ttl time.Duration
	var in string
	if op == "mint" {
		f.BoolVar(&generate, "generate-keys", false, "create a new 0600 keyset (omit tenant and purpose to generate only)")
		f.DurationVar(&ttl, "ttl", 15*time.Minute, "marker lifetime")
	} else {
		f.StringVar(&in, "input", "-", "marker file or stdin")
	}
	if err := parse(f, args); err != nil {
		return err
	}
	if *path == "" || *path == "-" || op == "mint" && ttl < time.Millisecond {
		return invalid
	}
	onlyKeys := generate && *tenant == "" && *purpose == ""
	if !onlyKeys && (!event.ValidRef(*tenant) || !event.ValidRef(*purpose)) {
		return invalid
	}
	var keys keySet
	if generate {
		var raw [64]byte
		if _, err := rand.Read(raw[:]); err != nil {
			return err
		}
		keys = keySet{"k1", map[string][]byte{"k1": raw[:32]}, raw[32:]}
		if err := writeJSON(*path, keys); err != nil {
			return err
		}
		if onlyKeys {
			return nil
		}
	} else {
		b, err := readSmall(*path, 1<<20)
		if err != nil {
			return err
		}
		defer clear(b)
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.DisallowUnknownFields()
		if dec.Decode(&keys) != nil || len(bytes.TrimSpace(b[dec.InputOffset():])) != 0 {
			return invalid
		}
	}
	svc, err := marker.New(marker.Config{ActiveKeyID: keys.Active, SigningKeys: keys.Signing, ReferenceKey: keys.Reference})
	if err != nil {
		return invalid
	}
	if op == "mint" {
		t, err := svc.Mint(*tenant, *purpose, ttl, time.Now())
		if errors.Is(err, marker.ErrInvalid) {
			return invalid
		}
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(os.Stdout, t.Raw())
		return err
	}
	b, err := readSmall(in, 256)
	if errors.Is(err, invalid) {
		return assertion
	}
	if err != nil {
		return err
	}
	defer clear(b)
	t, err := svc.Verify(string(bytes.TrimSuffix(bytes.TrimSuffix(b, []byte("\n")), []byte("\r"))), *tenant, *purpose, time.Now())
	if err != nil {
		return assertion
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]any{"verified": true, "marker_ref": svc.Reference(t)})
}
