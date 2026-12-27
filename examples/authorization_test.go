package examples_test

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestAuthorizationHeaders(t *testing.T) {
	for _, file := range []string{"envoy/ext_authz.yaml", "traefik/forward_auth.yaml", "nginx/auth_request.conf"} {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		config := strings.ToLower(string(data))
		for _, name := range []string{"content-type", "mcp-protocol-version", "mcp-session-id"} {
			if !strings.Contains(config, name) {
				t.Errorf("%s missing %s", file, name)
			}
		}
		for _, name := range []string{"request", "session", "credential", "fingerprint"} {
			header := "x-trailglass-" + name
			if !strings.Contains(config, header) {
				t.Errorf("%s missing %s", file, header)
			}
			if strings.HasSuffix(file, ".conf") && (!strings.Contains(config, "proxy_hide_header "+header+";") || strings.Contains(config, "auth_request_set $tg_"+name+" ") || !strings.Contains(config, "proxy_set_header "+header+` "";`)) {
				t.Errorf("unsafe request-only nginx handling for %s", header)
			}
		}
	}
}

// Exercise a real YAML parser without adding a Go module dependency.
func TestAuthorizationYAML(t *testing.T) {
	ruby, err := exec.LookPath("ruby")
	if err != nil {
		t.Skip("Ruby with standard YAML library unavailable")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	const parse = `
envoy, observe, traefik = ARGV.map { |file| YAML.safe_load(File.read(file)) }
hcm = envoy.fetch("static_resources").fetch("listeners").first.fetch("filter_chains").first.fetch("filters").first.fetch("typed_config")
auth = hcm.fetch("http_filters").first.fetch("typed_config").fetch("http_service").fetch("authorization_response")
headers = auth.fetch("dynamic_metadata_from_headers").fetch("patterns").map { |pattern| pattern.fetch("exact") }
private_headers = %w[request session credential fingerprint].map { |key| "x-trailglass-" + key }
raise unless (private_headers - headers).empty?
allowed = auth.fetch("allowed_client_headers").fetch("patterns").map { |pattern| pattern.fetch("exact") }
raise unless (allowed & private_headers).empty?
middlewares = traefik.fetch("http").fetch("middlewares")
forwarded = middlewares.fetch("gatekeeper").fetch("forwardAuth").fetch("authResponseHeaders", [])
removed = middlewares.fetch("gateway-auth").fetch("headers").fetch("customResponseHeaders")
raise unless forwarded.empty? && private_headers.all? { |name| removed.transform_keys(&:downcase).fetch(name) == "" }
print observe.first.fetch("typed_config").fetch("default_source_code").fetch("inline_string")
`
	source, err := exec.CommandContext(ctx, ruby, "-ryaml", "-e", parse, "envoy/ext_authz.yaml", "envoy/ext_authz_observe.yaml", "traefik/forward_auth.yaml").CombinedOutput()
	if err != nil {
		t.Fatalf("YAML validation: %v: %s", err, source)
	}
	t.Run("Lua", func(t *testing.T) {
		lua, err := exec.LookPath("lua")
		if err != nil {
			t.Skip("Lua interpreter unavailable")
		}
		const harness = `
local handle = {}
function handle:streamInfo() return self end
function handle:dynamicMetadata() return self end
function handle:headers() return self end
function handle:get(key) return self[key] end
function handle:set(namespace, key, value) self[namespace] = {[key] = value} end
function handle:bodyChunks()
  local n = 0
  return function()
    n = n + 1
    if n <= 2 then return {length = function() return n * 10 end} end
  end
end
function handle:httpCall(cluster, headers, body, timeout, async)
  assert(cluster == "trailglass" and headers[":path"] == "/v1/observe" and headers[":method"] == "POST")
  assert(headers["x-trailglass-auth"] and timeout == 500 and async)
  print(body)
end
handle[":status"] = "201"
envoy_on_request(handle)
envoy_on_response(handle)
handle["envoy.filters.http.ext_authz"] = {["x-trailglass-request"]="req", ["x-trailglass-credential"]="cred_demo"}
envoy_on_request(handle)
envoy_on_response(handle)
`
		cmd := exec.CommandContext(ctx, lua, "-")
		cmd.Stdin = strings.NewReader(string(source) + "\n" + harness)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("Lua filter: %v: %s", err, out)
		}
		var v map[string]any
		if err := json.Unmarshal(out, &v); err != nil || v["request_id"] != "req" || v["credential_ref"] != "cred_demo" || v["status"] != 201.0 || v["bytes_observed"] != 30.0 || v["skipped_reason"] != "byte_only" {
			t.Fatalf("invalid observation: %v: %s", err, out)
		}
	})
}
