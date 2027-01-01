// Package config loads agent configuration from environment variables
// and an optional config file at /etc/warnhack/server-agent/agent.conf.
package config

import (
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// Config holds all server agent configuration.
type Config struct {
	// Gateway connection
	GatewayURL         string `json:"gatewayUrl"`         // e.g. "https://terminalapi.warnhack.com"
	AgentToken         string `json:"agentToken"`         // JWT from registration
	AgentID            string `json:"agentId"`            // Assigned by gateway
	RegistrationSecret string `json:"registrationSecret"` // Stored for auto-re-registration on auth failure
	InstallToken       string `json:"-"`                  // One-click install token (env only, never persisted)

	// Agent identity
	AgentName string `json:"agentName"` // Human-readable name
	OrgID     string `json:"orgId"`     // Organization ID
	ServerID  string `json:"serverId"`  // Optional: bound to specific server

	// mTLS certificates (issued during registration)
	ClientCertPath  string `json:"clientCertPath"`  // Agent's client certificate
	ClientKeyPath   string `json:"clientKeyPath"`   // Agent's private key
	CACertPath      string `json:"caCertPath"`      // CA cert for verifying gateway
	CertFingerprint string `json:"certFingerprint"` // SHA-256 fingerprint

	// Command signing
	CommandSigningKey string `json:"commandSigningKey"` // HMAC key for verifying commands

	// Certificate pinning
	GatewayCertFingerprint string `json:"gatewayCertFingerprint"` // SHA-256 fingerprint of gateway TLS cert

	// Limits
	MaxChannels int `json:"maxChannels"` // Max concurrent PTY sessions
	MaxPerUser  int `json:"maxPerUser"`  // Max concurrent PTY sessions per user, see UserLimit

	// PTY defaults
	DefaultShell string `json:"defaultShell"` // e.g. "/bin/bash"
	DefaultCols  int    `json:"defaultCols"`
	DefaultRows  int    `json:"defaultRows"`
	RunAsUser    string `json:"runAsUser"` // System user for PTY sessions (enables full SSH-like access)

	// Metrics
	MetricsIntervalSec int `json:"metricsIntervalSec"` // Metrics push interval

	// Auto-update
	UpdateCheckURL      string `json:"updateCheckUrl"`      // Where to ask for the current version. Empty: WarnHack
	UpdateIntervalHours int    `json:"updateIntervalHours"` // How often to check
	AutoUpdate          bool   `json:"autoUpdate"`          // Off: only --update installs one
	KeepTerminals       bool   `json:"keepTerminals"`       // Updates leave terminals open. New in 4.40, off until it has proved itself

	// Direct connectivity
	DirectListenerEnabled bool   `json:"directListenerEnabled"` // Enable direct listener for local agent connections
	DirectListenerPort    int    `json:"directListenerPort"`    // 0 = OS-assigned
	DirectListenerHost    string `json:"directListenerHost"`    // Override for NAT (empty = auto-detect)

	// Paths
	ConfigPath string `json:"-"` // Path to config file
	LogPath    string `json:"logPath"`
}

// DefaultConfig returns sensible defaults.
func DefaultConfig() *Config {
	return &Config{
		GatewayURL:            "https://terminalapi.warnhack.com",
		MaxChannels:           10,
		MaxPerUser:            3,
		DefaultShell:          detectShell(),
		DefaultCols:           80,
		DefaultRows:           24,
		MetricsIntervalSec:    5,
		UpdateIntervalHours:   1,
		AutoUpdate:            true,
		ConfigPath:            "/etc/warnhack/server-agent/agent.conf",
		LogPath:               "/var/log/warnhack/server-agent/server-agent.log",
		AgentName:             hostname(),
		ClientCertPath:        "/etc/warnhack/server-agent/certs/client.pem",
		ClientKeyPath:         "/etc/warnhack/server-agent/certs/client-key.pem",
		CACertPath:            "/etc/warnhack/server-agent/certs/ca.pem",
		DirectListenerEnabled: false,
		DirectListenerPort:    9443,
	}
}

// Load reads config from file (if exists) then overlays env vars.
func Load() (*Config, error) {
	cfg := DefaultConfig()
	if p := os.Getenv("CONFIG_PATH"); p != "" {
		cfg.ConfigPath = p
	}
	if err := cfg.readFile(); err != nil {
		return nil, err
	}
	cfg.readEnvironment()
	return cfg, nil
}

func (cfg *Config) readFile() error {
	if data, err := os.ReadFile(cfg.ConfigPath); err == nil {
		// SECURITY: Support encrypted config files transparently
		if isEncryptedConfig(data) {
			decrypted, err := decryptConfig(data, cfg.ConfigPath)
			if err != nil {
				return fmt.Errorf("decrypt config %s: %w", cfg.ConfigPath, err)
			}
			data = decrypted
		}
		if err := json.Unmarshal(data, cfg); err != nil {
			return fmt.Errorf("invalid config file %s: %w", cfg.ConfigPath, err)
		}
	}
	return nil
}

// readEnvironment overlays the environment, which has the highest priority.
//
// These values end up in the config file with the next save. So a variable that
// is removed later stays in effect, see Settings.
func (cfg *Config) readEnvironment() {
	envStr(cfg, "GATEWAY_URL", &cfg.GatewayURL)
	envStr(cfg, "AGENT_TOKEN", &cfg.AgentToken)
	envStr(cfg, "AGENT_ID", &cfg.AgentID)
	envStr(cfg, "AGENT_NAME", &cfg.AgentName)
	envStr(cfg, "ORG_ID", &cfg.OrgID)
	envStr(cfg, "SERVER_ID", &cfg.ServerID)
	envStr(cfg, "DEFAULT_SHELL", &cfg.DefaultShell)
	envStr(cfg, "LOG_PATH", &cfg.LogPath)
	envStr(cfg, "REGISTRATION_TOKEN", &cfg.AgentToken) // alias
	envStr(cfg, "INSTALL_TOKEN", &cfg.InstallToken)    // one-click install token
	envStr(cfg, "CLIENT_CERT_PATH", &cfg.ClientCertPath)
	envStr(cfg, "CLIENT_KEY_PATH", &cfg.ClientKeyPath)
	envStr(cfg, "CA_CERT_PATH", &cfg.CACertPath)
	envStr(cfg, "CERT_FINGERPRINT", &cfg.CertFingerprint)
	envStr(cfg, "COMMAND_SIGNING_KEY", &cfg.CommandSigningKey)
	envStr(cfg, "GATEWAY_CERT_FINGERPRINT", &cfg.GatewayCertFingerprint)
	envStr(cfg, "RUN_AS_USER", &cfg.RunAsUser)
	envStr(cfg, "REGISTRATION_SECRET", &cfg.RegistrationSecret)
	envInt(cfg, "MAX_CHANNELS", &cfg.MaxChannels)
	envInt(cfg, "MAX_PER_USER", &cfg.MaxPerUser)
	envInt(cfg, "METRICS_INTERVAL_SEC", &cfg.MetricsIntervalSec)
	envInt(cfg, "UPDATE_INTERVAL_HOURS", &cfg.UpdateIntervalHours)
	envSwitch("AUTO_UPDATE", &cfg.AutoUpdate)
	envSwitch("KEEP_TERMINALS", &cfg.KeepTerminals)
	envBool(cfg, "DIRECT_LISTENER_ENABLED", &cfg.DirectListenerEnabled)
	envInt(cfg, "DIRECT_LISTENER_PORT", &cfg.DirectListenerPort)
	envStr(cfg, "DIRECT_LISTENER_HOST", &cfg.DirectListenerHost)
}

// Setting is a setting an administrator looks for when an agent behaves
// differently from what the service file says.
type Setting struct{ Name, Value, Origin string }

// Settings lists them with their origin: "environment", "saved" or "default".
func (c *Config) Settings() []Setting {
	d := DefaultConfig()
	list := []Setting{
		{"RUN_AS_USER", c.RunAsUser, d.RunAsUser},
		{"MAX_CHANNELS", strconv.Itoa(c.MaxChannels), strconv.Itoa(d.MaxChannels)},
		{"MAX_PER_USER", strconv.Itoa(c.MaxPerUser), strconv.Itoa(d.MaxPerUser)},
		{"AUTO_UPDATE", strconv.FormatBool(c.AutoUpdate), strconv.FormatBool(d.AutoUpdate)},
		{"KEEP_TERMINALS", strconv.FormatBool(c.KeepTerminals), strconv.FormatBool(d.KeepTerminals)},
		{"GATEWAY_URL", c.GatewayURL, d.GatewayURL},
		{"GATEWAY_CERT_FINGERPRINT", c.GatewayCertFingerprint, d.GatewayCertFingerprint},
	}
	for i := range list {
		s := &list[i]
		switch standard := s.Origin; {
		case os.Getenv(s.Name) != "":
			s.Origin = "environment"
		case s.Value != standard:
			s.Origin = "saved"
		default:
			s.Origin = "default"
		}
	}
	return list
}

// UserLimit is how many terminals one user may have open. Zero has always meant
// the default and not "no limit"; agents that have it saved must not lose their
// limit with an update.
func (c *Config) UserLimit() int {
	if c.MaxPerUser > 0 {
		return c.MaxPerUser
	}
	return DefaultConfig().MaxPerUser
}

// Validate checks required fields.
func (c *Config) Validate() error {
	if c.GatewayURL == "" {
		return fmt.Errorf("GATEWAY_URL is required")
	}
	if c.MaxChannels < 1 || c.MaxChannels > 100 {
		return fmt.Errorf("MAX_CHANNELS must be 1-100, got %d", c.MaxChannels)
	}
	return nil
}

// IsRegistered returns true if the agent has an ID + token.
func (c *Config) IsRegistered() bool {
	return c.AgentID != "" && c.AgentToken != ""
}

// HasMTLS returns true if mTLS certificates are configured.
func (c *Config) HasMTLS() bool {
	return c.ClientCertPath != "" && c.ClientKeyPath != "" && c.CACertPath != ""
}

// HasCommandSigning returns true if command signing key is configured.
func (c *Config) HasCommandSigning() bool {
	return c.CommandSigningKey != ""
}

// SaveToken persists a renewed token. Not if the agent was registered again as
// another one while this process was running: the next start has to find the new
// registration, and must not get this one back.
func (c *Config) SaveToken(token string) error {
	saved := &Config{ConfigPath: c.ConfigPath}
	if err := saved.readFile(); err == nil && saved.AgentID != "" && saved.AgentID != c.AgentID {
		return fmt.Errorf("this server was registered again as %s, restart the agent to use that", saved.AgentID)
	}
	return c.SaveRegistration(c.AgentID, token)
}

// SaveRegistration persists agentId, token, and security credentials to the config file.
// SECURITY: Config is encrypted at rest using AES-256-GCM to protect credentials
// from local file theft.
func (c *Config) SaveRegistration(agentID, token string) error {
	saveMu.Lock()
	defer saveMu.Unlock()
	c.AgentID = agentID
	c.AgentToken = token

	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}

	dir := c.ConfigPath[:strings.LastIndex(c.ConfigPath, "/")]
	if err := os.MkdirAll(dir, 0750); err != nil {
		return fmt.Errorf("cannot create config dir %s: %w", dir, err)
	}

	// Encrypt the config before writing to disk
	encrypted, err := encryptConfig(data, c.ConfigPath)
	if err != nil {
		// Fall back to plaintext if encryption fails (e.g. key dir not writable)
		// but log a warning — this should be investigated
		fmt.Fprintf(os.Stderr, "WARNING: Could not encrypt config, saving plaintext: %v\n", err)
		return writeFile(c.ConfigPath, data, 0600)
	}

	return writeFile(c.ConfigPath, encrypted, 0600)
}

// SaveCertificates writes mTLS certificate files to disk.
func (c *Config) SaveCertificates(clientCert, clientKey, caCert string) error {
	certDir := c.ClientCertPath[:strings.LastIndex(c.ClientCertPath, "/")]
	if err := os.MkdirAll(certDir, 0700); err != nil {
		return fmt.Errorf("cannot create cert dir %s: %w", certDir, err)
	}

	saveMu.Lock()
	defer saveMu.Unlock()
	if err := writeFile(c.ClientCertPath, []byte(clientCert), 0600); err != nil {
		return fmt.Errorf("write client cert: %w", err)
	}
	if err := writeFile(c.ClientKeyPath, []byte(clientKey), 0600); err != nil {
		return fmt.Errorf("write client key: %w", err)
	}
	if err := writeFile(c.CACertPath, []byte(caCert), 0644); err != nil {
		return fmt.Errorf("write CA cert: %w", err)
	}

	return nil
}

func detectShell() string {
	if shell := os.Getenv("SHELL"); shell != "" {
		return shell
	}
	for _, s := range []string{"/bin/bash", "/bin/sh", "/bin/zsh"} {
		if _, err := os.Stat(s); err == nil {
			return s
		}
	}
	return "/bin/sh"
}

func hostname() string {
	h, _ := os.Hostname()
	if h == "" {
		return "unnamed-agent"
	}
	return h
}

func envStr(_ *Config, key string, target *string) {
	if v := os.Getenv(key); v != "" {
		*target = v
	}
}

func envInt(_ *Config, key string, target *int) {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			*target = n
		}
	}
}

func envBool(_ *Config, key string, target *bool) {
	if v := os.Getenv(key); v != "" {
		*target = v == "1" || v == "true" || v == "yes"
	}
}

// envSwitch is for something that is on unless somebody turns it off. Whatever
// does not clearly say "on" turns it off: with a typing error, the wish not to
// have it counts.
func envSwitch(key string, target *bool) {
	if v := strings.ToLower(strings.TrimSpace(os.Getenv(key))); v != "" {
		*target = v == "1" || v == "true" || v == "yes" || v == "on"
	}
}
