package config

import (
	"bytes"
	"encoding/json"
	"io"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	HistorySegmentBytes = 64 << 20
	DefaultHistoryBytes = 1 << 30
	MaxHistoryBytes     = 1 << 40
)

// RuntimeConfig is shared by shield and authorize. Listener defaults depend
// on the selected command. File options contain paths, never key material.
type RuntimeConfig struct {
	// Shield command-line overrides are never read from or saved to runtime.json.
	APIPreset    bool          `json:"-"`
	MaxRecords   int           `json:"-"`
	BudgetWindow time.Duration `json:"-"`

	Tenant                  string   `json:"tenant"`
	Mode                    string   `json:"mode"`
	Listen                  string   `json:"listen"`
	Upstream                string   `json:"upstream"`
	UpstreamCAFile          string   `json:"upstream_ca_file,omitempty"`
	UpstreamTLSCert         string   `json:"upstream_tls_cert,omitempty"`
	UpstreamTLSKey          string   `json:"upstream_tls_key,omitempty"`
	PreserveHost            bool     `json:"preserve_host,omitempty"`
	DrainDelaySeconds       int      `json:"drain_delay_seconds,omitempty"`
	ShutdownTimeoutSeconds  int      `json:"shutdown_timeout_seconds,omitempty"`
	ConsoleListen           string   `json:"console_listen"`
	MetricsListen           string   `json:"metrics_listen,omitempty"`
	OperatorTokenFile       string   `json:"operator_token_file"`
	TLSCert                 string   `json:"tls_cert"`
	TLSKey                  string   `json:"tls_key"`
	StateDir                string   `json:"state_dir"`
	BudgetHistoryDir        string   `json:"budget_history_dir,omitempty"`
	BudgetHistoryMaxBytes   int64    `json:"budget_history_max_bytes,omitempty"`
	AuditLog                string   `json:"audit_log,omitempty"`
	StoreURL                string   `json:"store_url"`
	StoreURLFile            string   `json:"store_url_file,omitempty"`
	StorePoolSize           int      `json:"store_pool_size,omitempty"`
	StoreCAFile             string   `json:"store_ca_file,omitempty"`
	StoreTLSCert            string   `json:"store_tls_cert,omitempty"`
	StoreTLSKey             string   `json:"store_tls_key,omitempty"`
	RulesDir                string   `json:"rules_dir"`
	EngineConfig            string   `json:"engine_config"`
	RemediateConfig         string   `json:"remediate_config"`
	EnableApply             bool     `json:"enable_apply"`
	NormalizeAcceptEncoding bool     `json:"normalize_accept_encoding"`
	FailOpen                bool     `json:"fail_open"`
	TrustedProxies          []string `json:"trusted_proxies,omitzero"`
	CredentialHeaders       []string `json:"credential_headers,omitzero"`
	SessionCookie           string   `json:"session_cookie"`
	SessionHeader           string   `json:"session_header"`
	ActorHeader             string   `json:"actor_header"`
	WorkloadHeader          string   `json:"workload_header"`
	GraphQLPaths            []string `json:"graphql_paths,omitzero"`
	MCPErrorFormat          string   `json:"mcp_error_format,omitempty"`
	MCPPaths                []string `json:"mcp_paths,omitzero"`
	RouteTemplates          []string `json:"route_templates,omitzero"`
	DecoyPaths              []string `json:"decoy_paths,omitzero"`
	EnableSimulatedWrites   bool     `json:"enable_simulated_writes"`
	NetworkRemediation      bool     `json:"network_remediation"`
	PoWDifficulty           int      `json:"pow_difficulty"`
	Adapter                 string   `json:"adapter"`
	TokenFile               string   `json:"token_file"`
	ObservationMode         string   `json:"observation_mode,omitempty"`
}

func DefaultRuntime() RuntimeConfig {
	return RuntimeConfig{BudgetHistoryMaxBytes: DefaultHistoryBytes, Tenant: "local", Mode: "shadow", NormalizeAcceptEncoding: true, FailOpen: true, PoWDifficulty: 16, Adapter: "envoy", ShutdownTimeoutSeconds: 5}
}

func (r RuntimeConfig) ValidMCPErrorFormat() bool {
	return r.MCPErrorFormat == "" || r.MCPErrorFormat == "http" || r.MCPErrorFormat == "jsonrpc"
}

func (r RuntimeConfig) ValidHistory() bool {
	return r.BudgetHistoryDir != "-" && r.BudgetHistoryMaxBytes >= HistorySegmentBytes && r.BudgetHistoryMaxBytes <= MaxHistoryBytes
}

func (r RuntimeConfig) ValidShutdown() bool {
	return r.DrainDelaySeconds >= 0 && r.DrainDelaySeconds <= 300 &&
		r.ShutdownTimeoutSeconds >= 1 && r.ShutdownTimeoutSeconds <= 300
}

func (r RuntimeConfig) ValidUpstreamTLS() bool {
	return r.UpstreamCAFile != "-" && r.UpstreamTLSCert != "-" && r.UpstreamTLSKey != "-" &&
		(r.UpstreamTLSCert == "") == (r.UpstreamTLSKey == "") &&
		(r.UpstreamCAFile == "" && r.UpstreamTLSCert == "" || r.Upstream == "" || strings.HasPrefix(strings.ToLower(r.Upstream), "https://"))
}

func (r RuntimeConfig) ValidStoreSource() bool {
	if r.StoreURLFile == "-" || r.StoreURLFile != "" && r.StoreURL != "" ||
		r.StorePoolSize < 0 || r.StorePoolSize > 128 ||
		r.StoreCAFile == "-" || r.StoreTLSCert == "-" || r.StoreTLSKey == "-" ||
		(r.StoreTLSCert == "") != (r.StoreTLSKey == "") {
		return false
	}
	// File-backed URLs are checked when the store is opened.
	return r.StoreURL == "" || r.StoreCAFile == "" && r.StoreTLSCert == "" ||
		strings.HasPrefix(strings.ToLower(r.StoreURL), "rediss://")
}

// ValidJSONFields rejects duplicate, null or case-ambiguous object fields
// before typed decoding. Only lower-case snake_case and digest keys are valid.
func ValidJSONFields(data []byte) bool {
	return utf8.Valid(data) && unique(json.NewDecoder(bytes.NewReader(data)), 0)
}

func LoadRuntime(r io.Reader) (RuntimeConfig, error) {
	const limit = 1 << 20
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return RuntimeConfig{}, err
	}
	if len(data) > limit || !ValidJSONFields(data) {
		return RuntimeConfig{}, ErrInvalid
	}
	cfg := DefaultRuntime()
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if d.Decode(&cfg) != nil || len(bytes.Trim(data[d.InputOffset():], " \n\r\t")) > 0 ||
		!cfg.ValidMCPErrorFormat() || !cfg.ValidStoreSource() || !cfg.ValidUpstreamTLS() || !cfg.ValidShutdown() || !cfg.ValidHistory() {
		return RuntimeConfig{}, ErrInvalid
	}
	cfg.CredentialHeaders, err = NormalizeCredentialHeaders(cfg.CredentialHeaders)
	if err != nil {
		return RuntimeConfig{}, err
	}
	return cfg, nil
}

// HTTP field names are non-empty ASCII tokens (RFC 9110, section 5.6.2).
var headerName = regexp.MustCompile("^[a-zA-Z0-9!#$%&'*+.^_`|~-]+$")

func NormalizeCredentialHeaders(names []string) ([]string, error) {
	if len(names) == 1 && names[0] == "default" {
		return []string{"Authorization", "X-API-Key"}, nil
	}
	for _, name := range names {
		lower := strings.ToLower(name)
		if !headerName.MatchString(name) || strings.HasPrefix(lower, "x-trailglass-") {
			return nil, ErrInvalid
		}
		// These values are consumed as session, request or network metadata.
		// They must not double as secret-bearing credential headers.
		switch lower {
		case "cookie", "x-forwarded-for", "x-forwarded-method", "x-original-method",
			"x-forwarded-uri", "x-original-uri", "x-envoy-original-path":
			return nil, ErrInvalid
		}
	}
	return names, nil
}
