package inspect

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestSingleRPCMetadata(t *testing.T) {
	const call = `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"Get.order-1","arguments":{"id":"private"}},"id":`
	for _, id := range []string{`"abc"`, `"a\u0022b"`, "0", "-4.5e2", "9007199254740993", `"` + strings.Repeat("x", 126) + `"`, "null", "true", "[]", "{}", `"` + strings.Repeat("x", 127) + `"`} {
		var s RequestSignals
		inspectJSONRPC([]byte(call+id+"}"), &s, nil)
		want := id
		if len(id) > 128 || id == "null" || id == "true" || id == "[]" || id == "{}" {
			want = ""
		}
		if string(s.MCPRequestID) != want || s.MCPSingleTool != "Get.order-1" {
			t.Fatal(id, s)
		}
		b, err := json.Marshal(s)
		if err != nil || strings.Contains(string(b), "Get.order") || strings.Contains(string(b), "private") || strings.Contains(string(b), "MCPRequestID") {
			t.Fatal("private metadata exposed")
		}
	}
	for _, body := range []string{"[" + call + "1}]", call + `1,"id":2}`, call + `1,"ID":2}`, call + "1} trailing", call + "1", strings.Replace(call+"1}", `"name"`, `"name":"other","name"`, 1)} {
		var s RequestSignals
		inspectJSONRPC([]byte(body), &s, nil)
		if s.MCPRequestID != nil || s.MCPSingleTool != "" {
			t.Fatal("ambiguous call qualified")
		}
	}
	s := RequestSignals{MCPTruncated: true}
	inspectJSONRPC([]byte(call+"1}"), &s, nil)
	if s.MCPRequestID != nil || s.MCPSingleTool != "" {
		t.Fatal("clipped call qualified")
	}
	for _, name := range []string{"", ".", "..", "../foo", "a/b", "a\\b", "a\x00b", "K", strings.Repeat("x", 65)} {
		raw, err := json.Marshal(name)
		if err != nil {
			t.Fatal(err)
		}
		var s RequestSignals
		inspectJSONRPC([]byte(strings.Replace(call+"1}", `"Get.order-1"`, string(raw), 1)), &s, nil)
		if s.MCPSingleTool != "" {
			t.Fatal("invalid tool accepted")
		}
	}
}
