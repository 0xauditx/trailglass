package inspect

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
)

// Decode only envelope fields and the direct tool name. In particular,
// arguments are skipped by encoding/json and never copied into a map or log.
type rpcRequest struct {
	Version string `json:"jsonrpc"`
	Method  string `json:"method"`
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
		if err := dec.Decode(&item); err != nil {
			// Positional JSON-RPC params are valid but provide no MCP name.
			// Wrongly typed batch members do not invalidate their siblings.
			if _, ok := err.(*json.UnmarshalTypeError); !ok {
				return
			}
		}
		if item.Version == "2.0" && item.Method != "" {
			out.MCPDetected = true
			out.MCPBatchSize++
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
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.') {
			return false
		}
	}
	return true
}
