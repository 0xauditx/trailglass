package inspect

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"unicode/utf8"
)

// Decode only envelope fields and the direct tool name. In particular,
// arguments are skipped by encoding/json and never copied into a map or log.
type rpcRequest struct {
	ID      json.RawMessage `json:"id"`
	Version string          `json:"jsonrpc"`
	Method  string          `json:"method"`
	Params  struct {
		Name string `json:"name"`
	} `json:"params"`
}

func inspectJSONRPC(data []byte, out *RequestSignals, matchOverflow func(string) (bool, bool)) {
	data = bytes.TrimSpace(data)
	if len(data) == 0 || (data[0] != '{' && data[0] != '[') {
		return
	}
	// Reject malformed documents, but keep complete items in a clipped batch.
	if !out.MCPTruncated && !json.Valid(data) {
		return
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	batch := data[0] == '['
	if batch {
		if _, err := dec.Token(); err != nil {
			return
		}
	}
	for !batch || dec.More() {
		var item rpcRequest
		err := dec.Decode(&item)
		if err != nil {
			// Positional JSON-RPC params are valid but provide no MCP name.
			// Wrongly typed batch members do not invalidate their siblings.
			if _, ok := err.(*json.UnmarshalTypeError); !ok {
				return
			}
		}
		if item.Version == "2.0" && item.Method != "" {
			out.MCPDetected = true
			out.MCPBatchSize++
			if !batch && !out.MCPTruncated && err == nil && utf8.Valid(data) && unambiguousRPC(data) {
				// Only recognized control messages may ignore a route window.
				// An arbitrary JSON-RPC method can itself return business data.
				switch item.Method {
				case "initialize", "notifications/initialized", "ping", "tools/list", "resources/list", "resources/templates/list", "prompts/list":
					out.MCPControl = true
				}
				id := item.ID
				// RawMessage came from a validated JSON document. Keep the exact
				// scalar, including integers that cannot round-trip via float64.
				if len(id) > 0 && len(id) <= 128 && (id[0] == '"' || id[0] == '-' || id[0] >= '0' && id[0] <= '9') {
					out.MCPRequestID = id
				}
				name := item.Params.Name
				if item.Method == "tools/call" && name != "" && name != "." && name != ".." && safeToolName(name) {
					out.MCPSingleTool = name
				}
			}
			switch item.Method {
			case "tools/call":
				out.MCPToolCalls++
				out.addTool(item.Params.Name, matchOverflow)
			case "resources/read", "prompts/get":
				out.MCPResourceReads++
			case "tools/list", "resources/list", "prompts/list":
				out.MCPEnumCalls++
			}
		}
		if !batch {
			return
		}
	}
}

// encoding/json folds field names and merges duplicate objects. Do not
// reflect an ambiguous ID or assign an ambiguous call its own budget.
func unambiguousRPC(data []byte) bool {
	seen := make(map[string]bool, 5)
	valid := true
	check := func(key string) {
		lower := strings.ToLower(key)
		if key != lower || seen[lower] {
			valid = false
		}
		seen[lower] = true
	}
	objectMembers(data, func(key string, value []byte) {
		switch strings.ToLower(key) {
		case "id", "method", "jsonrpc":
			check(key)
		case "params":
			check(key)
			objectMembers(value, func(k string, _ []byte) {
				if strings.EqualFold(k, "name") {
					check(k)
				}
			})
		}
	})
	return valid
}

func (s *RequestSignals) addTool(name string, matchOverflow func(string) (bool, bool)) {
	name = strings.ToLower(name)
	if name == "" {
		return
	}
	if i := slices.Index(s.MCPToolNames, name); i >= 0 {
		s.MCPToolCounts[i]++
		return
	}
	// Never turn an overlong name into an exact match by clipping it.
	if len(s.MCPToolNames) >= 16 || !safeToolName(name) {
		if matchOverflow != nil {
			blocked, sensitive := matchOverflow(name)
			s.MCPOverflowBlocked = s.MCPOverflowBlocked || blocked
			if sensitive {
				s.MCPOverflowSensitive++
			}
		}
		return
	}
	s.MCPToolNames = append(s.MCPToolNames, name)
	s.MCPToolCounts = append(s.MCPToolCounts, 1)
}

// Keep only conventional MCP identifiers. Other names can still be checked
// by the immediate matcher without being carried into the decision queue.
func safeToolName(name string) bool {
	if len(name) > 64 {
		return false
	}
	for _, c := range name {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.') {
			return false
		}
	}
	return true
}
