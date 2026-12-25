package config

import (
	"encoding/json"
	"os"
	"reflect"
	"runtime"
	"testing"
	"time"
)

// The heartbeat and backoff values here deliberately differ from server-agent's, and
// the failure mode if someone "harmonises" them is silent: the agent still connects, still
// heartbeats, still reconnects, and quietly breaks the agreement with the gateway. Nothing
// breaks visibly, so only an assertion catches it.
//
// server-agent uses a 20s ping period and jitters reconnect by ±25%. Both are outside
// what this agent is allowed.

func TestHeartbeatIntervalIsThirtySeconds(t *testing.T) {
	if HeartbeatIntervalSec != 30 {
		t.Errorf("HeartbeatIntervalSec = %d, want 30", HeartbeatIntervalSec)
	}
}

// Successive heartbeats no earlier than 25s and no later than 35s apart.
func TestHeartbeatWindowMatchesRequirement(t *testing.T) {
	minSec, maxSec := HeartbeatWindow()

	if minSec != 25 {
		t.Errorf("window lower bound = %d, want 25", minSec)
	}
	if maxSec != 35 {
		t.Errorf("window upper bound = %d, want 35", maxSec)
	}
}

// The interval must sit strictly inside the window, not on an edge. On an edge, any
// scheduling delay at all pushes a heartbeat outside the allowed range.
func TestHeartbeatIntervalSitsInsideItsWindow(t *testing.T) {
	minSec, maxSec := HeartbeatWindow()

	if HeartbeatIntervalSec <= minSec {
		t.Errorf("interval %d is not above the lower bound %d; any delay would breach it",
			HeartbeatIntervalSec, minSec)
	}
	if HeartbeatIntervalSec >= maxSec {
		t.Errorf("interval %d is not below the upper bound %d; any delay would breach it",
			HeartbeatIntervalSec, maxSec)
	}
}

// The margin is what absorbs scheduling jitter, a slow write, or a GC pause. Five
// seconds either side is the requirement's allowance and the agent should have all of it.
func TestHeartbeatWindowIsSymmetricAroundTheInterval(t *testing.T) {
	minSec, maxSec := HeartbeatWindow()

	below := HeartbeatIntervalSec - minSec
	above := maxSec - HeartbeatIntervalSec

	if below != above {
		t.Errorf("window is asymmetric: %ds below, %ds above; one side has less tolerance than the other",
			below, above)
	}
	if below != 5 {
		t.Errorf("margin = %ds, want 5s either side", below)
	}
}

// server-agent heartbeats every 20s. Copying that here would put successive
// heartbeats 20s apart, below the 25s floor, and fail without any
// visible symptom.
func TestHeartbeatDiffersFromTheLinuxAgent(t *testing.T) {
	const linuxAgentPingPeriodSec = 20

	if HeartbeatIntervalSec == linuxAgentPingPeriodSec {
		t.Fatal("heartbeat interval matches server-agent's 20s ping period, " +
			"which is below the 25s floor")
	}

	minSec, _ := HeartbeatWindow()
	if linuxAgentPingPeriodSec >= minSec {
		t.Errorf("the Linux agent's %ds period is inside this agent's window; "+
			"the test no longer demonstrates the difference", linuxAgentPingPeriodSec)
	}
}

func TestBackoffConstantsMatchRequirement(t *testing.T) {
	// Start at 1s, double per failure, cap at 60s, jitter up to 20%.
	if BackoffBaseSec != 1 {
		t.Errorf("BackoffBaseSec = %d, want 1", BackoffBaseSec)
	}
	if BackoffMaxSec != 60 {
		t.Errorf("BackoffMaxSec = %d, want 60", BackoffMaxSec)
	}
	if BackoffJitterFrac != 0.20 {
		t.Errorf("BackoffJitterFrac = %v, want 0.20", BackoffJitterFrac)
	}
}

// server-agent jitters by ±25%. Beyond exceeding the 20% ceiling, the ± is wrong
// here: a negative jitter undercuts the schedule, which works against the purpose of
// backing off from a struggling gateway.
func TestJitterFractionDiffersFromTheLinuxAgent(t *testing.T) {
	const linuxAgentJitterFrac = 0.25

	if BackoffJitterFrac == linuxAgentJitterFrac {
		t.Fatal("jitter fraction matches server-agent's 25%, which exceeds the 20% ceiling")
	}
	if BackoffJitterFrac > 0.20 {
		t.Errorf("BackoffJitterFrac = %v exceeds the 20%% ceiling", BackoffJitterFrac)
	}
}

// The constants are seconds and are used to build durations elsewhere. A unit mix-up
// would be a factor of 1000 and is worth pinning.
func TestConstantsAreSecondsNotMilliseconds(t *testing.T) {
	if d := time.Duration(HeartbeatIntervalSec) * time.Second; d != 30*time.Second {
		t.Errorf("heartbeat as a duration = %v, want 30s", d)
	}
	if d := time.Duration(BackoffMaxSec) * time.Second; d != time.Minute {
		t.Errorf("backoff cap as a duration = %v, want 1m", d)
	}
}

// ─── Signing key persistence ────────────────────────────────────────────────
//
// The gateway shares the command signing key exactly once, at registration. If it is
// not written to disk here, it is gone after the first restart and every subsequent
// RDP_OFFER fails verification — an agent that connects, heartbeats, and silently
// never opens a desktop. These tests exist because that failure is invisible.

func TestSaveRegistrationPersistsTheSigningKey(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("WARNHACK_BASE_DIR", dir)

	c, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if err := c.SaveRegistration(Registration{
		AgentID:           "agent-1",
		AgentToken:        "token-1",
		CommandSigningKey: "deadbeef",
	}); err != nil {
		t.Fatalf("SaveRegistration: %v", err)
	}

	// Reload from disk rather than trusting the in-memory struct: the whole point is
	// that the value survives a restart.
	reloaded, err := Load()
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if reloaded.CommandSigningKey != "deadbeef" {
		t.Errorf("CommandSigningKey after reload = %q, want %q", reloaded.CommandSigningKey, "deadbeef")
	}
	if !reloaded.CanVerifyGateway() {
		t.Error("CanVerifyGateway() = false after persisting a key")
	}
}

// A re-registration that returns no signing key must not erase the one already held.
// Overwriting with "" would silently disable RDP on a host that was working.
func TestSaveRegistrationKeepsAnExistingSigningKeyWhenOmitted(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("WARNHACK_BASE_DIR", dir)

	c, _ := Load()
	if err := c.SaveRegistration(Registration{
		AgentID: "a", AgentToken: "t", CommandSigningKey: "keep-me",
	}); err != nil {
		t.Fatalf("first save: %v", err)
	}
	if err := c.SaveRegistration(Registration{
		AgentID: "a", AgentToken: "t2", // no signing key
	}); err != nil {
		t.Fatalf("second save: %v", err)
	}

	reloaded, _ := Load()
	if reloaded.CommandSigningKey != "keep-me" {
		t.Errorf("signing key = %q after a save that omitted it, want it preserved", reloaded.CommandSigningKey)
	}
	if reloaded.AgentToken != "t2" {
		t.Errorf("AgentToken = %q, want the newer t2", reloaded.AgentToken)
	}
}

// Missing identity is a programming error, not something to persist half of. A config
// file holding an agentId but no token would make IsRegistered false forever while
// looking populated.
func TestSaveRegistrationRejectsIncompleteIdentity(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("WARNHACK_BASE_DIR", dir)
	c, _ := Load()

	for _, reg := range []Registration{
		{AgentID: "", AgentToken: "t"},
		{AgentID: "a", AgentToken: ""},
	} {
		if err := c.SaveRegistration(reg); err == nil {
			t.Errorf("SaveRegistration(%+v) = nil, want an error", reg)
		}
	}
}

// CanVerifyGateway must not be folded into IsRegistered: an agent with no signing key
// is still registered and must still connect, so that the operator sees a host that is
// online and refusing offers rather than a host that vanished.
func TestCanVerifyGatewayIsIndependentOfIsRegistered(t *testing.T) {
	c := &Config{AgentID: "a", AgentToken: "t"}
	if !c.IsRegistered() {
		t.Fatal("IsRegistered() = false with both id and token set")
	}
	if c.CanVerifyGateway() {
		t.Error("CanVerifyGateway() = true with no signing key")
	}
}

func TestSigningKeyReadableFromEnvironment(t *testing.T) {
	t.Setenv("WARNHACK_BASE_DIR", t.TempDir())
	t.Setenv("COMMAND_SIGNING_KEY", "from-env")

	c, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.CommandSigningKey != "from-env" {
		t.Errorf("CommandSigningKey = %q, want from-env", c.CommandSigningKey)
	}
}

// ─── Saving a renewed token ─────────────────────────────────────────────────

func enrolledConfig(t *testing.T) *Config {
	t.Helper()
	t.Setenv("WARNHACK_BASE_DIR", t.TempDir())
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if err := c.SaveRegistration(Registration{AgentID: "agent-1", AgentToken: "old", CommandSigningKey: "key"}); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestSaveTokenChangesOnlyTheToken(t *testing.T) {
	c := enrolledConfig(t)
	// A field a newer version wrote, a stricter mode, and a value that came from the
	// environment: the first two stay, the last does not reach the file.
	if err := os.WriteFile(c.ConfigPath, []byte(`{"agentId":"agent-1","agentToken":"old","commandSigningKey":"key","gatewayUrl":"https://g","future":{"a":1}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(c.ConfigPath, 0o400); err != nil {
		t.Fatal(err)
	}
	c.GatewayURL = "https://from-the-environment"

	if err := c.SaveToken("new"); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(c.ConfigPath)
	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"agentId": "agent-1", "agentToken": "new", "commandSigningKey": "key", "gatewayUrl": "https://g", "future": map[string]any{"a": 1.0}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("file = %v, want %v", got, want)
	}
	if info, _ := os.Stat(c.ConfigPath); runtime.GOOS != "windows" && info.Mode().Perm() != 0o400 {
		t.Errorf("mode = %v, want it unchanged", info.Mode().Perm())
	}
	if files, _ := os.ReadDir(c.BaseDir); len(files) != 1 {
		t.Errorf("left behind: %v", files)
	}
}

// Enrolling again while the service still runs must win over the service's old identity.
func TestSaveTokenDoesNotOverwriteANewEnrollment(t *testing.T) {
	c := enrolledConfig(t)
	other, _ := Load()
	if err := other.SaveRegistration(Registration{AgentID: "agent-2", AgentToken: "theirs"}); err != nil {
		t.Fatal(err)
	}
	if err := c.SaveToken("new"); err == nil {
		t.Error("no error")
	}
	if now, _ := Load(); now.AgentID != "agent-2" || now.AgentToken != "theirs" {
		t.Errorf("file now holds %s / %s", now.AgentID, now.AgentToken)
	}
}

func TestAFailedWriteKeepsTheOldFile(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs a directory this user cannot write to")
	}
	c := enrolledConfig(t)
	if err := os.Chmod(c.BaseDir, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(c.BaseDir, 0o700)
	if err := c.SaveToken("new"); err == nil {
		t.Error("no error")
	}
	if now, _ := Load(); now.AgentToken != "old" {
		t.Errorf("token = %q", now.AgentToken)
	}
}
