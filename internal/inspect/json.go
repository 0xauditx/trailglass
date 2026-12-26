package inspect

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"strings"
)

const (
	maxDepth  = 32
	maxTokens = 16384
)

var defaultSensitive = []string{"email", "phone", "ssn", "token", "secret", "password", "api_key", "credit_card", "balance", "address"}

// ScanJSON counts complete elements of outermost collection arrays. A nested
// array in an already counted record contributes field telemetry, not records.
func ScanJSON(data []byte, opt Options) Summary {
	opt = opt.normalized()
	s := Summary{Truncated: len(data) > opt.MaxBytes}
	var r io.Reader = bytes.NewReader(data[:min(len(data), opt.MaxBytes)])
	var limited *io.LimitedReader
	switch strings.ToLower(strings.TrimSpace(opt.ContentEncoding)) {
	case "", "identity":
	case "gzip":
		gz, err := gzip.NewReader(r)
		if err != nil {
			return Summary{Truncated: true}
		}
		defer gz.Close()
		limited = &io.LimitedReader{R: gz, N: int64(opt.MaxDecompressedBytes)}
		r = limited
	default:
		return Summary{SkippedReason: "unsupported_encoding"}
	}
	keys := opt.SensitiveKeys
	if keys == nil {
		keys = defaultSensitive
	}
	scanner := jsonScanner{dec: json.NewDecoder(r), sensitive: make(map[string]bool, len(keys))}
	scanner.dec.UseNumber()
	for _, key := range keys {
		scanner.sensitive[strings.ToLower(key)] = false
	}
	if !scanner.value(0, &scanner.records, false) {
		s.Truncated = true
	} else if scanner.dec.More() {
		// More stops at a closing delimiter too, so verify EOF below.
		s.Truncated = true
	} else if _, err := scanner.dec.Token(); err != io.EOF {
		s.Truncated = true
	}
	if limited != nil && limited.N == 0 {
		s.Truncated = true
	}
	s.RecordCount = scanner.records
	s.SensitiveKeyHits = scanner.distinct
	if scanner.fields > 0 {
		s.SensitiveFieldDensity = float64(scanner.hits) / float64(scanner.fields)
	}
	return s
}

type jsonScanner struct {
	dec                                     *json.Decoder
	sensitive                               map[string]bool
	tokens, records, fields, hits, distinct int
}

func (j *jsonScanner) token() (json.Token, bool) {
	if j.tokens >= maxTokens {
		return nil, false
	}
	j.tokens++
	t, err := j.dec.Token()
	return t, err == nil
}

func collection(key string) bool {
	switch key {
	case "data", "items", "results", "records", "users", "customers", "orders", "accounts":
		return true
	}
	return false
}

// count receives the number of complete elements if this value is a collection.
func (j *jsonScanner) value(depth int, count *int, insideRecord bool) bool {
	t, ok := j.token()
	if !ok {
		return false
	}
	d, container := t.(json.Delim)
	if !container {
		return true
	}
	if depth >= maxDepth {
		return false
	}
	switch d {
	case '[':
		for j.dec.More() {
			if !j.value(depth+1, nil, insideRecord || count != nil) {
				return false
			}
			if count != nil {
				*count++
			}
		}
	case '{':
		// A GraphQL connection may expose the same records in both forms.
		// Account for complete elements even if its closing brace is clipped.
		var edges, nodes int
		defer func() { j.records += max(edges, nodes) }()
		for j.dec.More() {
			token, ok := j.token()
			key, isString := token.(string)
			if !ok || !isString {
				return false
			}
			key = strings.ToLower(key)
			j.fields++
			if seen, match := j.sensitive[key]; match {
				j.hits++
				if !seen {
					j.sensitive[key] = true
					j.distinct++
				}
			}
			var target *int
			if !insideRecord {
				switch {
				case key == "edges":
					target = &edges
				case key == "nodes":
					target = &nodes
				case collection(key):
					target = &j.records
				}
			}
			if !j.value(depth+1, target, insideRecord) {
				return false
			}
		}
	default:
		return false
	}
	_, ok = j.token()
	return ok
}
