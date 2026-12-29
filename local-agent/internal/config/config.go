// Package config provides configuration for the local agent.
package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Config holds local agent settings.
type Config struct {
	// Bind address — MUST be 127.0.0.1 for security
	BindAddr string
	Port     int

	// JWT signing secret (per-agent, from enrollment)
	SigningSecret string

	// Agent identity (from enrollment)
	AgentID     string
	EnrollToken string // Short-lived enrollment token (env only, never persisted)

	// Gateway URL for enrollment
	GatewayURL string

	// TLS
	CertPath string
	KeyPath  string
	UseTLS   bool

	// Security
	MaxSessionsPerMinute  int
	MaxConcurrentSessions int

	// AutoUpdate installs new versions. Off: only --update does.
	AutoUpdate bool

	// Logging
	LogLevel string
	LogPath  string

	// Paths
	ConfigDir string
	LogDir    string
}

// persistedConfig is the JSON structure saved to agent.json after enrollment.
type persistedConfig struct {
	AgentID       string `json:"agentId"`
	SigningSecret string `json:"signingSecret"`
}

// Load creates config from environment variables with safe defaults.
func Load() *Config {
	configDir := expandHome("~/.warnhack/local-agent")
	logDir := expandHome("~/.warnhack/local-agent/logs")

	cfg := &Config{
		BindAddr:              "127.0.0.1",
		Port:                  7777,
		GatewayURL:            "https://terminalapi.warnhack.com",
		CertPath:              filepath.Join(configDir, "cert.pem"),
		KeyPath:               filepath.Join(configDir, "key.pem"),
		UseTLS:                os.Getenv("USE_TLS") == "1",
		MaxSessionsPerMinute:  10,
		MaxConcurrentSessions: 5,
		AutoUpdate:            true,
		LogLevel:              "info",
		LogPath:               filepath.Join(logDir, "local-agent.log"),
		ConfigDir:             configDir,
		LogDir:                logDir,
	}

	if p := os.Getenv("PORT"); p != "" {
		if n, err := strconv.Atoi(p); err == nil {
			cfg.Port = n
		}
	}
	if v := os.Getenv("GATEWAY_URL"); v != "" {
		cfg.GatewayURL = v
	}
	if v := os.Getenv("MAX_SESSIONS_PER_MINUTE"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			cfg.MaxSessionsPerMinute = n
		}
	}
	if v := os.Getenv("MAX_CONCURRENT_SESSIONS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			cfg.MaxConcurrentSessions = n
		}
	}
	envSwitch("AUTO_UPDATE", &cfg.AutoUpdate)
	if v := os.Getenv("LOG_LEVEL"); v != "" {
		cfg.LogLevel = v
	}
	if v := os.Getenv("ENROLL_TOKEN"); v != "" {
		cfg.EnrollToken = v
	}
	if v := os.Getenv("CONFIG_DIR"); v != "" {
		cfg.ConfigDir = v
		configDir = v
	}
	if v := os.Getenv("LOG_DIR"); v != "" {
		cfg.LogDir = v
		cfg.LogPath = filepath.Join(v, "local-agent.log")
	}
	if v := os.Getenv("LOG_PATH"); v != "" {
		cfg.LogPath = v
	}

	// Load persisted enrollment credentials from agent.json
	cfg.loadPersistedConfig()

	// Env override for signing secret (legacy support)
	if v := os.Getenv("LOCAL_HELPER_SIGNING_SECRET"); v != "" {
		cfg.SigningSecret = v
	}

	return cfg
}

// loadPersistedConfig reads agentId + signingSecret from agent.json if it exists.
func (c *Config) loadPersistedConfig() {
	configPath := filepath.Join(c.ConfigDir, "agent.json")
	data, err := os.ReadFile(configPath)
	if err != nil {
		return // File doesn't exist yet — not enrolled
	}

	var pc persistedConfig
	if err := json.Unmarshal(data, &pc); err != nil {
		return
	}

	if pc.AgentID != "" {
		c.AgentID = pc.AgentID
	}
	if pc.SigningSecret != "" {
		c.SigningSecret = pc.SigningSecret
	}
}

// SaveEnrollment persists agentId and signingKey to agent.json.
func (c *Config) SaveEnrollment(agentID, signingKey string) error {
	c.AgentID = agentID
	c.SigningSecret = signingKey

	if err := os.MkdirAll(c.ConfigDir, 0700); err != nil {
		return fmt.Errorf("create config dir: %w", err)
	}

	pc := persistedConfig{
		AgentID:       agentID,
		SigningSecret: signingKey,
	}

	data, err := json.MarshalIndent(pc, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}

	configPath := filepath.Join(c.ConfigDir, "agent.json")
	if err := os.WriteFile(configPath, data, 0600); err != nil {
		return fmt.Errorf("write config: %w", err)
	}

	return nil
}

// IsEnrolled returns true if the agent has credentials from enrollment.
func (c *Config) IsEnrolled() bool {
	return c.AgentID != "" && c.SigningSecret != ""
}

func expandHome(path string) string {
	if len(path) > 1 && path[:2] == "~/" {
		home, _ := os.UserHomeDir()
		return home + path[1:]
	}
	return path
}

// envSwitch is for something that is on unless somebody turns it off. Whatever
// does not clearly say "on" turns it off: with a typing error, the wish not to
// have it counts.
func envSwitch(key string, target *bool) {
	if v := strings.ToLower(strings.TrimSpace(os.Getenv(key))); v != "" {
		*target = v == "1" || v == "true" || v == "yes" || v == "on"
	}
}
