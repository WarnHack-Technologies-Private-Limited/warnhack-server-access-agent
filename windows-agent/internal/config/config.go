// Package config loads Windows agent configuration and persists enrollment state.
//
// Every path is built with filepath.Join. The Linux server agent derives
// directories by string-slicing on '/'
// (config.ConfigPath[:strings.LastIndex(c.ConfigPath, "/")]), which cannot work
// against a Windows path — do not copy that pattern here.
package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"time"
)

// Default gateway, matching the other agents.
const defaultGatewayURL = "https://terminalapi.warnhack.com"

// Heartbeat and reconnect values.
//
// These deliberately differ from server-agent's connector.go, which heartbeats
// every 20s (pingPeriod) and jitters reconnect delays by ±25% (backoff). Copying
// those values here would fail both requirements:
//
//	1.5 — successive heartbeats no earlier than 25s and no later than 35s apart
//	1.6 — start at 1s, double per failure, cap 60s, jitter up to 20% of the delay
const (
	HeartbeatIntervalSec = 30
	BackoffBaseSec       = 1
	BackoffMaxSec        = 60
	BackoffJitterFrac    = 0.20
)

// Config is the agent's runtime configuration and persisted identity.
type Config struct {
	GatewayURL string `json:"gatewayUrl"`

	// Enrollment identity, written by SaveRegistration after a successful register.
	AgentID    string `json:"agentId,omitempty"`
	AgentToken string `json:"agentToken,omitempty"`

	// CommandSigningKey is the hex-encoded per-agent HMAC key the gateway derives at
	// registration. The gateway signs every control frame except DATA, so without
	// this key the agent cannot verify an RDP_OFFER and must refuse every one — it
	// would connect, heartbeat, and silently never open a desktop. Persisted because
	// the gateway shares it exactly once, during registration.
	CommandSigningKey string `json:"commandSigningKey,omitempty"`

	// InstallToken is supplied once, by the installer, and is not persisted.
	InstallToken string `json:"-"`

	AgentName string `json:"agentName,omitempty"`
	OrgID     string `json:"orgId,omitempty"`
	ServerID  string `json:"serverId,omitempty"`

	// Paths, all absolute and all derived from BaseDir.
	BaseDir    string `json:"-"`
	ConfigPath string `json:"-"`
	LogPath    string `json:"-"`
	CertDir    string `json:"-"`
}

// BaseDir returns the agent's data directory.
//
// %ProgramData% is the correct location for machine-wide service state: it is not
// tied to a user profile, which matters because the service runs without an
// interactive logon. ProgramData is used rather than
// %APPDATA%, which is per-user and would be empty for a service account.
func baseDir() string {
	if v := os.Getenv("WARNHACK_BASE_DIR"); v != "" {
		return v
	}
	if pd := os.Getenv("ProgramData"); pd != "" {
		return filepath.Join(pd, "WarnHack", "rdp-agent")
	}
	// Off Windows this is only reached by tests and by `--version`, both of which
	// never touch the filesystem. Keep it deterministic rather than empty.
	return filepath.Join(os.TempDir(), "warnhack-rdp-agent")
}

// Load builds a Config from defaults, the config file if present, and the
// environment, in that order — environment wins.
func Load() (*Config, error) {
	base := baseDir()
	c := &Config{
		GatewayURL: defaultGatewayURL,
		BaseDir:    base,
		ConfigPath: filepath.Join(base, "agent.json"),
		LogPath:    filepath.Join(base, "logs", "rdp-agent.log"),
		CertDir:    filepath.Join(base, "certs"),
	}
	if host, err := os.Hostname(); err == nil {
		c.AgentName = host
	}

	if data, err := os.ReadFile(c.ConfigPath); err == nil {
		// Unmarshal over the defaults so a partial file keeps them.
		if err := json.Unmarshal(data, c); err != nil {
			return nil, fmt.Errorf("parse %s: %w", c.ConfigPath, err)
		}
		// Paths are derived, never read from the file — a stale file must not be
		// able to redirect where the agent writes.
		c.BaseDir = base
		c.ConfigPath = filepath.Join(base, "agent.json")
		c.LogPath = filepath.Join(base, "logs", "rdp-agent.log")
		c.CertDir = filepath.Join(base, "certs")
	}

	applyEnv(c)
	return c, nil
}

func applyEnv(c *Config) {
	if v := os.Getenv("GATEWAY_URL"); v != "" {
		c.GatewayURL = v
	}
	if v := os.Getenv("INSTALL_TOKEN"); v != "" {
		c.InstallToken = v
	}
	if v := os.Getenv("AGENT_ID"); v != "" {
		c.AgentID = v
	}
	if v := os.Getenv("AGENT_TOKEN"); v != "" {
		c.AgentToken = v
	}
	if v := os.Getenv("COMMAND_SIGNING_KEY"); v != "" {
		c.CommandSigningKey = v
	}
	if v := os.Getenv("AGENT_NAME"); v != "" {
		c.AgentName = v
	}
	if v := os.Getenv("ORG_ID"); v != "" {
		c.OrgID = v
	}
	if v := os.Getenv("SERVER_ID"); v != "" {
		c.ServerID = v
	}
}

// Validate checks the configuration is usable before the agent starts work.
func (c *Config) Validate() error {
	if c.GatewayURL == "" {
		return fmt.Errorf("gatewayUrl is required")
	}
	return nil
}

// IsRegistered reports whether the agent holds an enrollment identity.
func (c *Config) IsRegistered() bool {
	return c.AgentID != "" && c.AgentToken != ""
}

// CanVerifyGateway reports whether the agent holds the key needed to verify signed
// gateway frames.
//
// Deliberately separate from IsRegistered. An agent enrolled against a gateway that
// returned no signing key is still a legitimately registered agent: it can connect,
// heartbeat, and report status. What it cannot do is trust an RDP_OFFER, so the
// control loop refuses offers instead of executing unverified ones. Folding this
// into IsRegistered would instead stop the agent connecting at all, turning a
// degraded capability into a total outage.
func (c *Config) CanVerifyGateway() bool {
	return c.CommandSigningKey != ""
}

// Registration is the identity enrollment returns and the agent persists.
//
// A struct rather than positional parameters because enrollment also returns a
// client certificate, key, and CA that a later task will persist here; growing a
// parameter list of same-typed strings is how the wrong value ends up in the wrong
// field with no compiler complaint.
type Registration struct {
	AgentID           string
	AgentToken        string
	CommandSigningKey string
}

// SaveRegistration persists the identity returned by enrollment.
//
// On restart the agent presents this identity and is reattached
// to its existing server record rather than creating a second one.
func (c *Config) SaveRegistration(reg Registration) error {
	if reg.AgentID == "" || reg.AgentToken == "" {
		return fmt.Errorf("registration requires both agentId and agentToken")
	}
	c.AgentID = reg.AgentID
	c.AgentToken = reg.AgentToken
	// An empty signing key does not erase one already held. A re-registration that
	// omits it leaves the agent able to verify offers; overwriting with "" would
	// silently disable RDP on a working host.
	if reg.CommandSigningKey != "" {
		c.CommandSigningKey = reg.CommandSigningKey
	}

	if err := os.MkdirAll(c.BaseDir, 0o700); err != nil {
		return fmt.Errorf("create %s: %w", c.BaseDir, err)
	}
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	return writeFile(c.ConfigPath, data)
}

// SaveToken persists a renewed agent token and leaves the rest of the file as it is.
//
// The file is read again rather than written from memory: the running service may be older
// than the file, and values that came from the environment do not belong in it. When the host
// was enrolled again as another agent meanwhile, that enrollment is kept.
func (c *Config) SaveToken(token string) error {
	raw, err := os.ReadFile(c.ConfigPath)
	if err != nil {
		return fmt.Errorf("read %s: %w", c.ConfigPath, err)
	}
	var file map[string]json.RawMessage
	if err := json.Unmarshal(raw, &file); err != nil {
		return fmt.Errorf("parse %s: %w", c.ConfigPath, err)
	}
	var id string
	if err := json.Unmarshal(file["agentId"], &id); err != nil || id != c.AgentID {
		return fmt.Errorf("%s belongs to another enrollment, restart the agent to use it", c.ConfigPath)
	}
	if file["agentToken"], err = json.Marshal(token); err != nil {
		return fmt.Errorf("marshal token: %w", err)
	}
	data, err := json.MarshalIndent(file, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	return writeFile(c.ConfigPath, data)
}

// writeFile replaces path in one step, so a crash or a full disk leaves the old file.
//
// It holds credentials. An existing file keeps its permissions; a new one is 0600, which is
// advisory on Windows: there the ACL of the directory decides (internal/protect).
func writeFile(path string, data []byte) (err error) {
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary file: %w", err)
	}
	defer func() {
		if err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmp.Name())
		}
	}()
	if info, statErr := os.Stat(path); statErr == nil {
		if err = tmp.Chmod(info.Mode().Perm()); err != nil && runtime.GOOS != "windows" {
			return fmt.Errorf("keep permissions of %s: %w", path, err)
		}
	}
	if _, err = tmp.Write(data); err != nil {
		return fmt.Errorf("write %s: %w", tmp.Name(), err)
	}
	if err = tmp.Sync(); err != nil {
		return fmt.Errorf("write %s: %w", tmp.Name(), err)
	}
	if err = tmp.Close(); err != nil {
		return fmt.Errorf("write %s: %w", tmp.Name(), err)
	}
	// On Windows a virus scanner or --status may have the file open for a moment.
	for try := 0; ; try++ {
		if err = replaceFile(tmp.Name(), path); err == nil {
			return nil
		}
		if try == 4 {
			return fmt.Errorf("replace %s: %w", path, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// HeartbeatWindow returns the inclusive bounds allowed between
// successive heartbeats. Exposed so the control loop and its tests agree on one
// definition instead of restating the numbers.
func HeartbeatWindow() (minSec, maxSec int) {
	return HeartbeatIntervalSec - 5, HeartbeatIntervalSec + 5
}

// envInt is retained for the config knobs the capture and encode packages will
// add once the early prototype selects a stack.
func envInt(key string, def int) int {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}
