package inspect

import (
	"bytes"
	"encoding/json"
	"io"
	"mime"
	"strings"
)

// Look ahead only at direct members so wire order cannot change the choice
// between structuredContent and its text mirror. Borrow slices of the prefix,
// including the last unfinished value. The token walker validates the JSON.
func objectMembers(data []byte, visit func(string, []byte)) {
	data = bytes.TrimSpace(data)
	if len(data) == 0 || data[0] != '{' {
		return
	}
	depth := 1
	for i := 1; i < len(data); i++ {
		switch data[i] {
		case '{', '[':
			depth++
		case '}', ']':
			depth--
			if depth == 0 {
				return
			}
		case '"':
			start := i
			for i++; i < len(data) && data[i] != '"'; i++ {
				if data[i] == '\\' {
					i++
				}
			}
			if depth != 1 || i >= len(data) {
				continue
			}
			tail := bytes.TrimLeft(data[i+1:], " \t\r\n")
			if len(tail) == 0 || tail[0] != ':' {
				continue
			}
			key := string(data[start+1 : i])
			if strings.Contains(key, `\`) && json.Unmarshal(data[start:i+1], &key) != nil {
				return
			}
			visit(key, bytes.TrimLeft(tail[1:], " \t\r\n"))
		}
	}
}

type mcpEnvelope struct {
	structured bool
	data       []byte
}

func inspectEnvelopeResult(data []byte) *mcpEnvelope {
	if !bytes.Contains(data, []byte("jsonrpc")) && !bytes.Contains(data, []byte(`\u`)) {
		return nil
	}
	var rpc, invalid bool
	var result []byte
	objectMembers(data, func(key string, value []byte) {
		switch key {
		case "method", "error":
			invalid = true
		case "jsonrpc":
			var version string
			rpc = len(value) > 0 && value[0] == '"' &&
				json.NewDecoder(bytes.NewReader(value)).Decode(&version) == nil && version == "2.0"
		case "result":
			result = value
		}
	})
	if !rpc || invalid {
		return nil
	}
	m := &mcpEnvelope{data: data}
	var found bool
	objectMembers(result, func(key string, value []byte) {
		switch key {
		case "structuredContent":
			m.structured = !bytes.HasPrefix(value, []byte("null"))
			found = true
		case "content", "contents":
			found = true
		}
	})
	if !found {
		return nil
	}
	return m
}

type mcpBlock struct {
	kind, media, text            string
	isResource, hasText, clipped bool
	resource                     *mcpBlock
}

// The envelope and business data share one scanner. Reset only the logical
// collection path, keeping the physical depth already used by the wrapper.
func (j *jsonScanner) businessRoot(depth int) bool {
	old := j.baseDepth
	j.baseDepth = depth
	ok := j.value(depth, &j.records, false, "")
	j.baseDepth = old
	return ok
}

func (j *jsonScanner) scanBlock(b *mcpBlock, depth int) bool {
	if b.kind == "resource" {
		b = b.resource
		depth++
	}
	if b == nil || !b.hasText {
		return true
	}
	media := "application/json"
	var params map[string]string
	switch {
	case b.isResource:
		var err error
		media, params, err = mime.ParseMediaType(b.media)
		if err != nil {
			return true
		}
	case b.kind == "text":
		b.text = strings.TrimSpace(b.text)
		if !strings.HasPrefix(b.text, "[") && !strings.HasPrefix(b.text, "{") {
			return true
		}
	default:
		return true
	}
	outer, base := j.dec, j.baseDepth
	defer func() { j.dec, j.baseDepth = outer, base }()
	j.baseDepth = depth
	var s prefixResult
	s.Truncated = b.clipped
	switch {
	case isJSON(media):
		j.decodeJSON(strings.NewReader(b.text), &s.Summary, nil)
	case media == "application/ndjson" || media == "application/x-ndjson":
		j.scanNDJSON([]byte(b.text), &s)
	case media == "text/csv":
		if b.clipped {
			b.text = b.text[:strings.LastIndexByte(b.text, '\n')+1]
		}
		j.scanCSV([]byte(b.text), &s, !strings.EqualFold(params["header"], "absent"))
	}
	return !s.Truncated
}

func (m *mcpEnvelope) member(j *jsonScanner, depth int, key string) bool {
	if depth == 0 && key == "result" {
		return j.walk(1, nil, true, key, m)
	}
	if depth == 1 {
		switch key {
		case "structuredContent":
			return j.businessRoot(depth + 1)
		case "content", "contents":
			if key == "contents" || !m.structured {
				return m.blocks(j, key)
			}
		}
	}
	// Metadata and the compatibility mirror still consume outer tokens.
	return j.value(depth+1, nil, true, "")
}

func (m *mcpEnvelope) blocks(j *jsonScanner, key string) bool {
	t, ok := j.token()
	if !ok || t != json.Delim('[') {
		return ok && t == nil
	}
	for j.dec.More() {
		b := mcpBlock{isResource: key == "contents"}
		complete := m.block(j, &b, 3)
		if !j.scanBlock(&b, 4) || !complete {
			return false
		}
	}
	_, ok = j.token()
	return ok
}

func (m *mcpEnvelope) block(j *jsonScanner, b *mcpBlock, depth int) bool {
	if t, ok := j.token(); !ok || t != json.Delim('{') {
		return false
	}
	for j.dec.More() {
		t, ok := j.token()
		key, valid := t.(string)
		if !ok || !valid {
			return false
		}
		j.field(strings.ToLower(key))
		switch {
		case key == "resource" && !b.isResource:
			b.resource = &mcpBlock{isResource: true}
			if !m.block(j, b.resource, depth+1) {
				return false
			}
		case key == "type" && !b.isResource, key == "mimeType", key == "text":
			if j.tokens == maxTokens {
				return false
			}
			t, ok := j.token()
			if !ok {
				if key == "text" {
					b.clipped = true
					b.hasText = clippedText(m.data[j.dec.InputOffset():], &b.text)
				}
				return false
			}
			v, stringValue := t.(string)
			if !stringValue && t != nil {
				return false
			}
			switch key {
			case "type":
				b.kind = v
			case "mimeType":
				b.media = v
			case "text":
				b.text, b.hasText = v, stringValue
			}
		default:
			if !j.value(depth+1, nil, true, "") {
				return false
			}
		}
	}
	_, ok := j.token()
	return ok
}

// A cut inside a quoted string leaves the decoder at its opening quote.
// Drop an unfinished escape and close only the outer string for unquoting.
// The inner decoder still sees the original, incomplete business document.
func clippedText(raw []byte, text *string) bool {
	if len(raw) == 0 || raw[0] != '"' {
		return false
	}
	for i := 1; i < len(raw); i++ {
		switch raw[i] {
		case '"':
			return false
		case '\\':
			start := i
			i++
			if i < len(raw) && raw[i] == 'u' {
				i += 4
			}
			if i >= len(raw) {
				raw = raw[:start]
			}
		}
	}
	return json.NewDecoder(io.MultiReader(bytes.NewReader(raw), strings.NewReader(`"`))).Decode(text) == nil
}
