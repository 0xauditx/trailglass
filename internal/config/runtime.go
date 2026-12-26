package config

import (
	"bytes"
	"encoding/json"
	"io"
	"unicode/utf8"
)

// RuntimeConfig is shared by shield and authorize. Listener defaults depend
// on the selected command. File options contain paths, never key material.
type RuntimeConfig struct {
	Tenant                  string   `json:"tenant"`
	Mode                    string   `json:"mode"`
	Listen                  string   `json:"listen"`
	Upstream                string   `json:"upstream"`
	ConsoleListen           string   `json:"console_listen"`
	MetricsListen           string   `json:"metrics_listen,omitempty"`
	OperatorTokenFile       string   `json:"operator_token_file"`
	TLSCert                 string   `json:"tls_cert"`
	TLSKey                  string   `json:"tls_key"`
	StateDir                string   `json:"state_dir"`
	AuditLog                string   `json:"audit_log,omitempty"`
	StoreURL                string   `json:"store_url"`
	StoreURLFile            string   `json:"store_url_file,omitempty"`
	RulesDir                string   `json:"rules_dir"`
	EngineConfig            string   `json:"engine_config"`
	RemediateConfig         string   `json:"remediate_config"`
	EnableApply             bool     `json:"enable_apply"`
	NormalizeAcceptEncoding bool     `json:"normalize_accept_encoding"`
	FailOpen                bool     `json:"fail_open"`
	TrustedProxies          []string `json:"trusted_proxies,omitzero"`
	SessionCookie           string   `json:"session_cookie"`
	SessionHeader           string   `json:"session_header"`
	ActorHeader             string   `json:"actor_header"`
	WorkloadHeader          string   `json:"workload_header"`
	RouteTemplates          []string `json:"route_templates,omitzero"`
	DecoyPaths              []string `json:"decoy_paths,omitzero"`
	EnableSimulatedWrites   bool     `json:"enable_simulated_writes"`
	NetworkRemediation      bool     `json:"network_remediation"`
	PoWDifficulty           int      `json:"pow_difficulty"`
	Adapter                 string   `json:"adapter"`
	TokenFile               string   `json:"token_file"`
}

func DefaultRuntime() RuntimeConfig {
	return RuntimeConfig{Tenant: "local", Mode: "shadow", NormalizeAcceptEncoding: true, FailOpen: true, PoWDifficulty: 16, Adapter: "envoy"}
}

func (r RuntimeConfig) ValidStoreSource() bool {
	return r.StoreURLFile == "" || (r.StoreURLFile != "-" && r.StoreURL == "")
}

func LoadRuntime(r io.Reader) (RuntimeConfig, error) {
	const limit = 1 << 20
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return RuntimeConfig{}, err
	}
	if len(data) > limit || !utf8.Valid(data) || !unique(json.NewDecoder(bytes.NewReader(data)), 0) {
		return RuntimeConfig{}, ErrInvalid
	}
	cfg := DefaultRuntime()
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if d.Decode(&cfg) != nil || len(bytes.Trim(data[d.InputOffset():], " \n\r\t")) > 0 || !cfg.ValidStoreSource() {
		return RuntimeConfig{}, ErrInvalid
	}
	return cfg, nil
}
