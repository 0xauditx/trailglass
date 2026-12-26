package inspect

import (
	"bytes"
	"encoding/json"
)

func (j *jsonScanner) scanSSE(data []byte, s *Summary) {
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	// Compact data lines into the consumed part of the private prefix. Each
	// removed field name leaves room for the newline between payload lines.
	payload := data[:0]
	for len(data) > 0 {
		line := data
		if i := bytes.IndexAny(data, "\r\n"); i >= 0 {
			end := i + 1
			if data[i] == '\r' && end < len(data) && data[end] == '\n' {
				end++
			}
			line, data = data[:i], data[end:]
		} else {
			data = nil
		}
		if value, ok := bytes.CutPrefix(line, []byte("data:")); ok {
			payload = append(payload, bytes.TrimPrefix(value, []byte{' '})...)
			payload = append(payload, '\n')
		} else if bytes.Equal(line, []byte("data")) {
			payload = append(payload, '\n')
		}
		// Only a clean EOF can stand in for a missing final blank line.
		if len(line) != 0 && (len(data) != 0 || s.Truncated) {
			continue
		}
		frame := bytes.TrimSpace(payload)
		payload = payload[:0]
		if len(frame) == 0 || (frame[0] != '{' && frame[0] != '[') || bytes.Equal(frame, []byte("[DONE]")) {
			continue
		}
		// Validate before updating shared counts so malformed events cannot
		// contribute partial records. Keep one token budget for the stream.
		if !json.Valid(frame) {
			continue
		}
		s.SkippedReason = ""
		j.dec = json.NewDecoder(bytes.NewReader(frame))
		j.dec.UseNumber()
		if !j.value(0, &j.records, false) {
			s.Truncated = true
			return
		}
	}
}
