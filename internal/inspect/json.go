package inspect

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
)

const (
	maxDepth  = 32
	maxTokens = 16384
)

var defaultSensitive = []string{"email", "phone", "ssn", "token", "secret", "password", "api_key", "credit_card", "balance", "address"}

// DefaultCollectionKeys returns a fresh list for each rule snapshot.
func DefaultCollectionKeys() []string {
	return []string{"data", "items", "results", "records", "users", "customers", "orders", "accounts"}
}

// ScanJSON counts complete elements of outermost collection arrays. A nested
// array in an already counted record contributes field telemetry, not records.
func ScanJSON(data []byte, opt Options) Summary {
	return scanPrefix(data, opt.normalized(), "application/json", false)
}

func newScanner(opt Options) jsonScanner {
	if len(opt.CollectionKeys) == 0 {
		opt.DefaultCollectionMode = true
		opt.CollectionKeys = DefaultCollectionKeys()
	}
	keys := opt.SensitiveKeys
	if keys == nil {
		keys = defaultSensitive
	}
	j := jsonScanner{
		scopedEnvelopes: opt.DefaultCollectionMode,
		sensitive:       make(map[string]bool, len(keys)),
		collections:     make(map[string]bool, len(opt.CollectionKeys)),
	}
	for _, key := range keys {
		j.sensitive[strings.ToLower(key)] = false
	}
	for _, key := range opt.CollectionKeys {
		j.collections[key] = true
	}
	return j
}

func (j *jsonScanner) scanJSON(data []byte, s *Summary) {
	j.dec = json.NewDecoder(bytes.NewReader(data))
	j.dec.UseNumber()
	if !j.value(0, &j.records, false, "") {
		s.Truncated = true
	} else if _, err := j.dec.Token(); err != io.EOF {
		s.Truncated = true
	}
}

func (j *jsonScanner) scanNDJSON(data []byte, s *prefixResult) {
	clipped := s.Truncated
	for len(data) > 0 {
		line, rest, terminated := bytes.Cut(data, []byte{'\n'})
		data = rest
		if !terminated {
			if clipped {
				return
			}
			before := j.summary(s.Summary)
			s.beforeEOF = &before
		}
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		if line[0] != '{' || !json.Valid(line) {
			s.Truncated = true
			continue
		}
		j.dec = json.NewDecoder(bytes.NewReader(line))
		j.dec.UseNumber()
		if !j.value(0, nil, true, "") {
			s.Truncated = true
			return
		}
		j.records++
	}
}

type jsonScanner struct {
	scopedEnvelopes                         bool
	dec                                     *json.Decoder
	sensitive, collections                  map[string]bool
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

func (j *jsonScanner) field(key string) {
	j.fields++
	if seen, match := j.sensitive[key]; match {
		j.hits++
		if !seen {
			j.sensitive[key] = true
			j.distinct++
		}
	}
}

// count receives the number of complete elements if this value is a collection.
func (j *jsonScanner) value(depth int, count *int, insideRecord bool, parentKey string) bool {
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
			if !j.value(depth+1, nil, insideRecord || count != nil, "") {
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
			j.field(key)
			var target *int
			if !insideRecord {
				switch {
				case key == "edges":
					target = &edges
				case key == "nodes":
					target = &nodes
				case j.collections[key],
					j.scopedEnvelopes && depth == 0 && key == "value",
					j.scopedEnvelopes && depth == 1 && parentKey == "hits" && key == "hits":
					target = &j.records
				}
			}
			if !j.value(depth+1, target, insideRecord, key) {
				return false
			}
		}
	default:
		return false
	}
	_, ok = j.token()
	return ok
}
