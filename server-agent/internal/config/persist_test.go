package config

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/server-agent/internal/smalldisk"
)

func testConfig(t *testing.T, dir string) *Config {
	t.Helper()
	old := configKeyPath
	configKeyPath = filepath.Join(dir, "config.key")
	t.Cleanup(func() { configKeyPath = old })
	c := DefaultConfig()
	c.ConfigPath = filepath.Join(dir, "agent", "agent.conf")
	c.ClientCertPath = filepath.Join(dir, "certs", "client.pem")
	c.ClientKeyPath = filepath.Join(dir, "certs", "client-key.pem")
	c.CACertPath = filepath.Join(dir, "certs", "ca.pem")
	c.CommandSigningKey = strings.Repeat("k", 6000) // more than one block
	return c
}

func load(t *testing.T, path string) *Config {
	t.Helper()
	t.Setenv("CONFIG_PATH", path)
	c, err := Load()
	if err != nil {
		t.Fatalf("the agent would not start any more: %v", err)
	}
	return c
}

// The token is saved every few hours. On a full disk that used to leave an
// empty config file, and the agent did not survive its next restart.
func TestFullDiskKeepsTheConfig(t *testing.T) {
	smalldisk.Run(t, "256k", func(t *testing.T, dir string) {
		c := testConfig(t, dir)
		if err := c.SaveRegistration("agent_1", "old-token"); err != nil {
			t.Fatal(err)
		}
		if err := c.SaveCertificates("cert", "key", "ca"); err != nil {
			t.Fatal(err)
		}
		smalldisk.Fill(t, filepath.Join(dir, "big"), 0)

		if err := c.SaveRegistration("agent_1", strings.Repeat("long", 4096)); err == nil {
			t.Fatal("the disk was not full")
		}
		if got := load(t, c.ConfigPath); got.AgentID != "agent_1" || got.AgentToken != "old-token" {
			t.Fatalf("got id=%q token=%q", got.AgentID, got.AgentToken)
		}
		// What fits into the space the files already have is still saved.
		if err := c.SaveRegistration("agent_1", "tok"); err != nil {
			t.Fatal(err)
		}
		if got := load(t, c.ConfigPath); got.AgentToken != "tok" {
			t.Fatalf("token=%q", got.AgentToken)
		}
		if err := c.SaveCertificates("c2", "k2", "a2"); err != nil {
			t.Fatal(err)
		}
		if b, _ := os.ReadFile(c.ClientCertPath); string(b) != "c2" {
			t.Fatalf("certificate %q", b)
		}

		_ = os.Remove(filepath.Join(dir, "big"))
		if err := c.SaveRegistration("agent_1", "new-token"); err != nil {
			t.Fatal(err)
		}
		if got := load(t, c.ConfigPath); got.AgentToken != "new-token" {
			t.Fatal("not saved after space was freed")
		}
		if left, _ := filepath.Glob(filepath.Join(dir, "*", ".*")); len(left) > 0 {
			t.Fatalf("temporary files left: %v", left)
		}
	})
}

func TestConcurrentSavesLeaveAReadableConfig(t *testing.T) {
	c := testConfig(t, t.TempDir())
	_ = c.SaveRegistration("agent_1", "tok")
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			own := *c
			for j := 0; j < 20; j++ {
				if err := own.SaveRegistration("agent_1", "tok"); err != nil {
					t.Error(err)
				}
			}
		}()
	}
	for i := 0; i < 50; i++ {
		load(t, c.ConfigPath)
	}
	wg.Wait()
	if info, _ := os.Stat(c.ConfigPath); info.Mode().Perm() != 0600 {
		t.Errorf("mode %v", info.Mode())
	}
}

// A key that cannot be read right now must not be replaced: the config could
// never be decrypted again.
func TestUnreadableKeyIsNotReplaced(t *testing.T) {
	dir := t.TempDir()
	c := testConfig(t, dir)
	if err := c.SaveRegistration("agent_1", "tok"); err != nil {
		t.Fatal(err)
	}
	want, _ := os.ReadFile(configKeyPath)
	_ = os.Chmod(configKeyPath, 0)
	if _, err := os.ReadFile(configKeyPath); err == nil {
		t.Skip("running as root")
	}
	if _, err := getOrCreateKey(configKeyPath); err == nil {
		t.Error("a new key was made")
	}
	_ = os.Chmod(configKeyPath, 0600)
	if got, _ := os.ReadFile(configKeyPath); string(got) != string(want) {
		t.Fatal("the key was replaced")
	}
}

// The default was an address at GitHub under a name that anybody could have taken.
func TestNoForeignUpdateAddress(t *testing.T) {
	if u := DefaultConfig().UpdateCheckURL; u != "" {
		t.Errorf("default update address %q", u)
	}
}

// The running agent renews its token at some point. That must not undo a new
// registration made meanwhile.
func TestRenewedTokenDoesNotUndoANewRegistration(t *testing.T) {
	old := configKeyPath
	configKeyPath = filepath.Join(t.TempDir(), "key")
	defer func() { configKeyPath = old }()
	path := filepath.Join(t.TempDir(), "agent.conf")
	running := &Config{ConfigPath: path}
	if err := running.SaveRegistration("agent_old", "t1"); err != nil {
		t.Fatal(err)
	}
	if err := running.SaveToken("t1b"); err != nil {
		t.Fatal(err)
	}
	if err := (&Config{ConfigPath: path}).SaveRegistration("agent_new", "t2"); err != nil {
		t.Fatal(err)
	}
	if err := running.SaveToken("t1c"); err == nil {
		t.Error("saved over another registration")
	}
	now := &Config{ConfigPath: path}
	if err := now.readFile(); err != nil || now.AgentID != "agent_new" || now.AgentToken != "t2" {
		t.Errorf("%+v, %v", now, err)
	}
}

func TestOriginOfSettings(t *testing.T) {
	t.Setenv("MAX_CHANNELS", "20")
	c := DefaultConfig()
	c.RunAsUser, c.MaxChannels = "deploy", 20
	got := map[string]string{}
	for _, s := range c.Settings() {
		got[s.Name] = s.Value + " " + s.Origin
	}
	for name, want := range map[string]string{"RUN_AS_USER": "deploy saved", "MAX_CHANNELS": "20 environment", "MAX_PER_USER": "3 default"} {
		if got[name] != want {
			t.Errorf("%s: %q, want %q", name, got[name], want)
		}
	}
}

// Turned off once, it stays off: also without the variable, and after the agent
// saved its settings. Agents from before the setting existed keep updating.
func TestAutoUpdateIsRemembered(t *testing.T) {
	old := configKeyPath
	configKeyPath = filepath.Join(t.TempDir(), "key")
	defer func() { configKeyPath = old }()
	path := filepath.Join(t.TempDir(), "agent.conf")
	t.Setenv("CONFIG_PATH", path)
	load := func(value string) *Config {
		t.Helper()
		t.Setenv("AUTO_UPDATE", value)
		c, err := Load()
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	if err := os.WriteFile(path, []byte(`{"agentId":"a","updateIntervalHours":1}`), 0600); err != nil {
		t.Fatal(err)
	}
	if !load("").AutoUpdate {
		t.Error("an older agent stopped updating")
	}
	if err := load("False").SaveRegistration("a", "t"); err != nil {
		t.Fatal(err)
	}
	if load("").AutoUpdate {
		t.Error("on again without the variable")
	}
	for _, s := range load("").Settings() {
		if s.Name == "AUTO_UPDATE" && (s.Value != "false" || s.Origin != "saved") {
			t.Errorf("%+v", s)
		}
	}
	if !load("true").AutoUpdate || load("flase").AutoUpdate {
		t.Error("the variable does not win")
	}
}
