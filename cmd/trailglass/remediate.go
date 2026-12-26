package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"time"

	"github.com/0xauditx/trailglass/internal/enforce"
	"github.com/0xauditx/trailglass/internal/event"
	"github.com/0xauditx/trailglass/internal/remediate"
)

func openRemediation(path, journal string, enable bool, resolver *remediate.IPResolver) (*remediate.Dispatcher, error) {
	if path == "" || path == "-" || journal == "-" {
		return nil, invalid
	}
	data, err := readSmall(path, 1<<20)
	if err != nil {
		return nil, err
	}
	defer clear(data)
	var cfg remediate.Config
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if dec.Decode(&cfg) != nil || dec.Decode(new(any)) != io.EOF {
		return nil, invalid
	}
	if journal != "" {
		cfg.Journal = journal
	}
	cfg.Resolver = resolver
	cfg.EnableApply = enable
	return remediate.Open(cfg)
}

func remediateCommand(args []string) (err error) {
	f := flags("remediate")
	path := f.String("config", "", "adapter configuration file")
	input := f.String("input", "-", "live decision JSONL file or -")
	journal := f.String("journal", "", "dedicated durable operation journal")
	enable := f.Bool("enable-apply", false, "execute adapter writes and persist receipts")
	dry := f.Bool("dry-run", false, "preview only (default)")
	if err = parse(f, args); err != nil {
		return err
	}
	if *enable && *dry {
		return invalid
	}
	file := os.Stdin
	if *input != "-" {
		file, err = os.Open(*input)
		if err != nil {
			return err
		}
		defer file.Close()
	}
	d, err := openRemediation(*path, *journal, *enable, nil)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, d.Close()) }()
	scan := bufio.NewScanner(file)
	scan.Buffer(make([]byte, event.MaxBytes), event.MaxBytes)
	for scan.Scan() {
		var v enforce.DecisionRecord
		dec := json.NewDecoder(bytes.NewReader(scan.Bytes()))
		dec.DisallowUnknownFields()
		if dec.Decode(&v) != nil || dec.Decode(new(any)) != io.EOF {
			return invalid
		}
		switch v.Action {
		case enforce.ActionBlock, enforce.ActionAllow, enforce.ActionChallenge, enforce.ActionDecoyIsolate:
		default:
			return invalid
		}
		if err = d.Submit(v); err != nil {
			return err
		}
	}
	if err = scan.Err(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	err = d.Wait(ctx)
	out := json.NewEncoder(os.Stdout)
	for _, r := range d.Receipts() {
		if writeErr := out.Encode(r); writeErr != nil {
			return errors.Join(err, writeErr)
		}
	}
	return err
}
