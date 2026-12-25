// ============================================================
// Live-terminal command policy — real-bash harness
// ============================================================
// These tests generate the rc script + policy file exactly as OpenChannel
// does and run a real `bash --rcfile` shell against them. The v1 policy
// shipped with a trap that printed "blocked" and ran the command anyway
// (missing extdebug) — a bug only an execution test can catch.
//
// Two harness subtleties:
//  1. `bash -i` ECHOES every typed line, so plain markers match the echoed
//     input too. Every execution assertion therefore uses an arithmetic
//     marker like MARK-$((40+2)): the echoed input contains the literal
//     "MARK-$((40+2))" while only a really executed echo prints MARK-42.
//  2. Patterns are SYNTHETIC (zz-*) — a broken trap can never damage the
//     host by accidentally running a real destructive command.
// ============================================================

package pty

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"strings"
	"sync"
	"testing"
	"time"
)

// pol builds a block-mode policy with the given rules.
func pol(rules ...PolicyRule) *CommandPolicy {
	return &CommandPolicy{Policy: "block", Rules: rules}
}

func subRule(p string) PolicyRule {
	return PolicyRule{Pattern: p, Mode: "substring", Category: "blocked"}
}

func headRule(p string) PolicyRule {
	return PolicyRule{Pattern: p, Mode: "command-head", Category: "blocked"}
}

func allowSub(p string) PolicyRule {
	return PolicyRule{Pattern: p, Mode: "substring", Category: "allowed"}
}

// rcContent builds the rc script for the policy and returns its content.
// buildRCScript returns a temp-file path (the caller must remove it).
func rcContent(t *testing.T, policy *CommandPolicy, policyPath string) string {
	t.Helper()
	cur, _ := user.Current()
	username := "root"
	if cur != nil && cur.Username != "" {
		username = cur.Username
	}
	rc := buildRCScript(username, "", policyPath, policy)
	if rc == "/dev/null" {
		t.Fatal("buildRCScript failed (returned /dev/null)")
	}
	t.Cleanup(func() { os.Remove(rc) })
	data, err := os.ReadFile(rc)
	if err != nil {
		t.Fatalf("read rc script: %v", err)
	}
	return string(data)
}

// runBash runs a generated `bash --rcfile` shell with stdin, returning
// combined output. The policy file is written exactly as OpenChannel does.
func runBash(t *testing.T, policy *CommandPolicy, stdin string) string {
	t.Helper()

	bin, err := exec.LookPath("bash")
	if err != nil {
		t.Skipf("bash not available: %v", err)
	}

	policyPath := ""
	if policy != nil && policy.Policy == "block" {
		p, perr := writePolicyFile(4242, policy)
		if perr != nil {
			t.Fatalf("writePolicyFile: %v", perr)
		}
		policyPath = p
		t.Cleanup(func() { os.Remove(p) })
	}

	cur, _ := user.Current()
	username := "root"
	if cur != nil && cur.Username != "" {
		username = cur.Username
	}
	rc := buildRCScript(username, "", policyPath, policy)
	if rc != "/dev/null" {
		t.Cleanup(func() { os.Remove(rc) })
	}

	cmd := exec.Command(bin, "--rcfile", rc, "-i")
	cmd.Env = append(os.Environ(), "HISTFILE=/dev/null")
	cmd.Stdin = strings.NewReader(stdin + "\nexit\n")
	outBytes, _ := cmd.CombinedOutput()
	return string(outBytes)
}

// ─── Harness execution tests (arithmetic markers prove what ran) ───

func TestPolicyBlocksMatchingCommand(t *testing.T) {
	out := runBash(t, pol(subRule("zz-danger")), `echo "MARK1-$((40+2)) zz-danger"`)
	if strings.Contains(out, "MARK1-42") {
		t.Fatalf("blocked command still executed:\n%s", out)
	}
	if !strings.Contains(out, "blocked by command policy") {
		t.Fatalf("no block message:\n%s", out)
	}
	if !strings.Contains(out, "approval request was sent to your organization") {
		t.Fatalf("blocked message does not mention the approval flow:\n%s", out)
	}
}

func TestPolicyAllowsSafeCommands(t *testing.T) {
	out := runBash(t, pol(subRule("zz-danger")), `echo "SAFE-$((40+3))"`)
	if !strings.Contains(out, "SAFE-43") {
		t.Fatalf("safe command did not run:\n%s", out)
	}
	if strings.Contains(out, "blocked by command policy") {
		t.Fatal("safe command was blocked")
	}
}

func TestPolicyShellSurvivesBlocks(t *testing.T) {
	out := runBash(t, pol(subRule("zz-danger")), "echo \"MARK2-$((40+4)) zz-danger\"\necho \"ALIVE-$((40+5))\"")
	if !strings.Contains(out, "ALIVE-45") {
		t.Fatalf("shell did not survive a blocked command:\n%s", out)
	}
	if strings.Contains(out, "MARK2-44") {
		t.Fatal("blocked command executed")
	}
}

func TestPolicyBlocksMixedAndCompoundCommands(t *testing.T) {
	out := runBash(t, pol(subRule("zz-danger")), `
echo "FIRST-$((40+6))" && echo "zz-danger SECOND-$((40+7))"
echo "THIRD-$((40+8))"; echo "zz-danger FOURTH-$((40+9))"
echo "x" | grep "zz-danger"
echo "nested $(echo zz-danger SUB-$((40+10)))"
`)
	if !strings.Contains(out, "FIRST-46") {
		t.Fatal("&& : safe first segment did not run")
	}
	if strings.Contains(out, "SECOND-47") {
		t.Fatal("&& : blocked second segment executed")
	}
	if !strings.Contains(out, "THIRD-48") {
		t.Fatal("; : safe first segment did not run")
	}
	if strings.Contains(out, "FOURTH-49") {
		t.Fatal("; : blocked second segment executed")
	}
	if strings.Contains(out, "SUB-50") {
		t.Fatal("command substitution executed a blocked segment")
	}
	if strings.Count(out, "blocked by command policy") < 3 {
		t.Fatalf("expected blocks for &&, ;, pipe and $() segments, got:\n%s", out)
	}
}

func TestCommandHeadModeHasNoFalsePositives(t *testing.T) {
	out := runBash(t, pol(headRule("zzhead")), `
echo "zzhead in an argument ARG-$((40+11))"
man zzhead
echo "HEAD-$((40+12))"
`)
	if !strings.Contains(out, "ARG-51") {
		t.Fatalf("command-head rule blocked a command that merely mentions the pattern:\n%s", out)
	}
	if !strings.Contains(out, "HEAD-52") {
		t.Fatalf("shell misbehaved after false-positive check:\n%s", out)
	}
}

func TestCommandHeadModeBlocksToolFamily(t *testing.T) {
	// zzhead.ext4 exercises the `pattern.*` family form (mkfs → mkfs.ext4);
	// `command zzhead` proves wrapper-prefix stripping.
	out := runBash(t, pol(headRule("zzhead")), "echo \"SENT-$((40+13))\"\nzzhead.ext4 --wreck /dev/zz\ncommand zzhead\n")
	if !strings.Contains(out, "SENT-53") {
		t.Fatalf("safe command did not run:\n%s", out)
	}
	blocks := strings.Count(out, "blocked by command policy")
	if blocks != 2 {
		t.Fatalf("expected 2 blocks (zzhead.ext4 + command zzhead), got %d:\n%s", blocks, out)
	}
}

func TestAllowRuleOverridesBlock(t *testing.T) {
	out := runBash(t, pol(subRule("zz-danger"), allowSub("zz-approved")), `echo "zz-approved zz-danger OK-$((40+14))"`)
	if !strings.Contains(out, "OK-54") {
		t.Fatalf("allow rule did not override the block:\n%s", out)
	}
	if strings.Contains(out, "blocked by command policy") {
		t.Fatal("allow-override command was blocked anyway")
	}
}

func TestGrantAllowsExactCommand(t *testing.T) {
	granted := `echo "zz-danger GRANTED-$((40+15))"`
	p := pol(subRule("zz-danger"))
	p.Grants = []PolicyGrant{{Command: granted, ExpiresAt: time.Now().Add(1 * time.Hour).UnixMilli()}}
	out := runBash(t, p, granted+"\necho \"NEXT-$((40+16)) zz-danger\"")
	if !strings.Contains(out, "GRANTED-55") {
		t.Fatalf("active grant did not allow the exact command:\n%s", out)
	}
	if !strings.Contains(out, "allowed by approval grant") {
		t.Fatalf("grant notice missing:\n%s", out)
	}
	if strings.Contains(out, "NEXT-56") {
		t.Fatal("grant leaked to a different command")
	}
}

func TestExpiredGrantDoesNotAllow(t *testing.T) {
	granted := `echo "zz-danger EXP-$((40+17))"`
	p := pol(subRule("zz-danger"))
	p.Grants = []PolicyGrant{{Command: granted, ExpiresAt: time.Now().Add(-1 * time.Hour).UnixMilli()}}
	out := runBash(t, p, granted)
	if strings.Contains(out, "EXP-57") {
		t.Fatal("expired grant still allowed the command")
	}
	if !strings.Contains(out, "blocked by command policy") {
		t.Fatalf("expired grant did not fall back to blocking:\n%s", out)
	}
}

func TestCompletionGuardNeverBlocks(t *testing.T) {
	// COMP_LINE is what bash exports while a programmable completion runs;
	// with the guard, the trap must skip the check entirely.
	out := runBash(t, pol(subRule("zz-danger")), `COMP_LINE="fake" && echo "zz-danger COMP-$((40+18))"`)
	if !strings.Contains(out, "COMP-58") {
		t.Fatalf("completion guard failed:\n%s", out)
	}
}

func TestAuditModeNeverBlocks(t *testing.T) {
	p := pol(subRule("zz-danger"))
	p.Policy = "audit"
	out := runBash(t, p, `echo "AUDIT-$((40+19)) zz-danger"`)
	if !strings.Contains(out, "AUDIT-59") {
		t.Fatalf("audit mode must not block:\n%s", out)
	}
	if strings.Contains(out, "blocked by command policy") {
		t.Fatal("audit mode blocked a command")
	}
}

func TestMissingPolicyFileFailsOpen(t *testing.T) {
	// No policy at all (audit org / pre-policy session): nothing may change.
	out := runBash(t, nil, `echo "NOPL-$((40+20))"`)
	if !strings.Contains(out, "NOPL-60") {
		t.Fatalf("no-policy session blocked a command:\n%s", out)
	}
}

// ─── Live session: policy file rewrite applies without reconnect ───

type bufSync struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (b *bufSync) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *bufSync) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func waitForCond(t *testing.T, b *bufSync, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s; output:\n%s", what, b.String())
}

func waitFor(t *testing.T, b *bufSync, substr string) {
	waitForCond(t, b, fmt.Sprintf("substring %q", substr), func() bool {
		return strings.Contains(b.String(), substr)
	})
}

func TestPolicyFileRewriteReachesLiveSession(t *testing.T) {
	bin, err := exec.LookPath("bash")
	if err != nil {
		t.Skipf("bash not available: %v", err)
	}

	blockedCmd := `echo "BEFORE-$((40+21)) zz-danger"`
	p := pol(subRule("zz-danger"))
	policyPath, err := writePolicyFile(9191, p)
	if err != nil {
		t.Fatalf("writePolicyFile: %v", err)
	}
	t.Cleanup(func() { os.Remove(policyPath) })

	cur, _ := user.Current()
	username := "root"
	if cur != nil && cur.Username != "" {
		username = cur.Username
	}
	rc := buildRCScript(username, "", policyPath, p)
	if rc != "/dev/null" {
		t.Cleanup(func() { os.Remove(rc) })
	}

	cmd := exec.Command(bin, "--rcfile", rc, "-i")
	cmd.Env = append(os.Environ(), "HISTFILE=/dev/null")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatalf("stdin pipe: %v", err)
	}
	out := &bufSync{}
	cmd.Stdout = out
	cmd.Stderr = out
	if err := cmd.Start(); err != nil {
		t.Fatalf("start bash: %v", err)
	}
	defer func() { _ = cmd.Process.Kill() }()

	// Before the rewrite: blocked.
	_, _ = stdin.Write([]byte(blockedCmd + "\n"))
	waitFor(t, out, "blocked by command policy")
	if strings.Contains(out.String(), "BEFORE-61") {
		t.Fatalf("initial rules did not block:\n%s", out.String())
	}

	// Rewrite the policy file exactly as UpdatePolicy does (write + rename),
	// granting the previously blocked command.
	p.Grants = []PolicyGrant{{
		Command:   blockedCmd,
		ExpiresAt: time.Now().Add(1 * time.Hour).UnixMilli(),
	}}
	tmp := policyPath + ".tmp"
	if err := os.WriteFile(tmp, []byte(renderPolicy(p)), 0644); err != nil {
		t.Fatalf("rewrite: %v", err)
	}
	if err := os.Rename(tmp, policyPath); err != nil {
		t.Fatalf("rename: %v", err)
	}

	// Same live session, same command: now granted.
	_, _ = stdin.Write([]byte(blockedCmd + "\n"))
	waitFor(t, out, "BEFORE-61")

	// The grant is exact-command: a different blocked command still refuses.
	_, _ = stdin.Write([]byte("echo \"STILL-$((40+22)) zz-danger\"\n"))
	waitForCond(t, out, "second block message", func() bool {
		return strings.Count(out.String(), "blocked by command policy") >= 2
	})
	if strings.Contains(out.String(), "STILL-62") {
		t.Fatalf("exact-command grant leaked to another command:\n%s", out.String())
	}
}

// ─── Unit tests (no bash needed) ───

func TestBuildRCScriptEnablesExtdebugOnlyInBlockMode(t *testing.T) {
	blockRC := rcContent(t, pol(subRule("x")), "/tmp/wh-policy-fake.sh")
	if !strings.Contains(blockRC, "shopt -s extdebug") {
		t.Fatal("block-mode rcfile must enable extdebug — without it the DEBUG trap's non-zero return is ignored and blocked commands RUN (the v1 bug)")
	}
	if !strings.Contains(blockRC, "WARNHACK_POLICY=") {
		t.Fatal("block-mode rcfile must export WARNHACK_POLICY")
	}
	if !strings.Contains(blockRC, "__wh_pol_check") {
		t.Fatal("block-mode rcfile must install the policy trap")
	}

	audit := pol(subRule("x"))
	audit.Policy = "audit"
	auditRC := rcContent(t, audit, "")
	if strings.Contains(auditRC, "extdebug") {
		t.Fatal("audit-mode rcfile must not enable extdebug (zero behavior change for audit orgs)")
	}
	if strings.Contains(auditRC, "__wh_pol_check") {
		t.Fatal("audit-mode rcfile must not install the policy trap")
	}
}

func TestRenderPolicySplitsCategoriesAndModes(t *testing.T) {
	content := renderPolicy(pol(
		subRule("sub1"),
		headRule("head1"),
		allowSub("ok1"),
		PolicyRule{Pattern: "dangerhead", Mode: "command-head", Category: "dangerous"},
	))
	for _, want := range []string{
		"__wh_allow_sub=(\n\t'ok1'",
		"__wh_allow_head=()",
		"__wh_block_sub=(\n\t'sub1'",
		"__wh_block_head=(\n\t'head1'",
		"__wh_danger_sub=()",
		"__wh_danger_head=(\n\t'dangerhead'",
		"__wh_grants=(",
	} {
		if !strings.Contains(content, want) {
			t.Fatalf("renderPolicy missing %q in:\n%s", want, content)
		}
	}
}

func TestRenderPolicyLegacyBlocklistNormalization(t *testing.T) {
	// Old gateways send only Blocklist — every entry becomes a blocked/substring rule.
	content := renderPolicy(&CommandPolicy{
		Policy:    "block",
		Blocklist: []string{"legacy1", "legacy2"},
	})
	if !strings.Contains(content, "'legacy1'") || !strings.Contains(content, "'legacy2'") {
		t.Fatalf("legacy blocklist lost:\n%s", content)
	}
	if strings.Contains(content, "__wh_allow_sub=(\n\t") {
		t.Fatal("legacy policy must not produce allow rules")
	}
}

func TestRenderPolicyGrantsCarryExpiry(t *testing.T) {
	content := renderPolicy(&CommandPolicy{
		Policy: "block",
		Grants: []PolicyGrant{{Command: "echo hi", ExpiresAt: 1700000000000}},
	})
	if !strings.Contains(content, "1700000000000|echo hi") {
		t.Fatalf("grant not rendered:\n%s", content)
	}
}

func TestUpdatePolicyRewritesOnlyThatUsersSessions(t *testing.T) {
	s := NewSpawner("bash", 10, "", nil, nil)

	own, err := writePolicyFile(7001, pol(subRule("old-rule")))
	if err != nil {
		t.Fatalf("policy file: %v", err)
	}
	defer os.Remove(own)
	other, err := writePolicyFile(7002, pol(subRule("untouched")))
	if err != nil {
		t.Fatalf("policy file: %v", err)
	}
	defer os.Remove(other)

	s.channels[7001] = &channel{cmd: &exec.Cmd{}, policyPath: own}
	s.channels[7002] = &channel{cmd: &exec.Cmd{}, policyPath: other}
	s.channelUser[7001] = "user-a"
	s.channelUser[7002] = "user-b"

	n := s.UpdatePolicy("user-a", pol(subRule("new-rule")))
	if n != 1 {
		t.Fatalf("UpdatePolicy updated %d sessions, want 1", n)
	}

	ownContent, _ := os.ReadFile(own)
	if !strings.Contains(string(ownContent), "new-rule") || strings.Contains(string(ownContent), "old-rule") {
		t.Fatalf("user-a policy file not rewritten:\n%s", ownContent)
	}
	otherContent, _ := os.ReadFile(other)
	if !strings.Contains(string(otherContent), "untouched") {
		t.Fatalf("user-b policy file was modified:\n%s", otherContent)
	}

	if n := s.UpdatePolicy("user-nobody", pol(subRule("x"))); n != 0 {
		t.Fatalf("UpdatePolicy for unknown user updated %d sessions", n)
	}
}

// Local terminals have no per-user count, but approvals must reach them too.
func TestUpdatePolicyReachesLocalTerminals(t *testing.T) {
	s := NewSpawner("bash", 10, "", nil, nil)
	path, err := writePolicyFile(7003, pol(subRule("old-rule")))
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(path)
	s.channels[7003] = &channel{cmd: &exec.Cmd{}, policyPath: path, policyUser: "user-a"}

	if n := s.UpdatePolicy("user-a", pol(subRule("new-rule"))); n != 1 {
		t.Fatalf("updated %d sessions, want 1", n)
	}
	if n := s.UpdatePolicy("", pol(subRule("x"))); n != 0 {
		t.Fatalf("an update for nobody changed %d sessions", n)
	}
	content, _ := os.ReadFile(path)
	if !strings.Contains(string(content), "new-rule") {
		t.Fatalf("policy not rewritten:\n%s", content)
	}
}

func TestPolicyHitRecordParsing(t *testing.T) {
	// The trap writes WARNHACK_POLICY_HIT with base64 fields; verify the
	// FIFO parser round-trips the blocked command with policyAction set.
	cmdStr := "echo \"zz-danger MARK\""
	line := fmt.Sprintf(
		"WARNHACK_POLICY_HIT\t%d\tblocked\t%s\t%s\t%s",
		time.Now().UnixMilli(),
		base64.StdEncoding.EncodeToString([]byte("zz-danger")),  // matched pattern
		base64.StdEncoding.EncodeToString([]byte("/home/test")), // cwd
		base64.StdEncoding.EncodeToString([]byte(cmdStr)),
	)
	var captured map[string]interface{}
	s := NewSpawner("bash", 5, "", nil, nil)
	s.onCommand = func(_ uint32, payload []byte) {
		_ = json.Unmarshal(payload, &captured)
	}
	s.handleCommandLine(3, line)

	if captured == nil {
		t.Fatal("onCommand not called for WARNHACK_POLICY_HIT")
	}
	if captured["command"] != cmdStr {
		t.Fatalf("command mismatch: %v", captured["command"])
	}
	if captured["policyAction"] != "blocked" {
		t.Fatalf("policyAction mismatch: %v", captured["policyAction"])
	}
	if captured["pattern"] != "zz-danger" {
		t.Fatalf("pattern mismatch: %v", captured["pattern"])
	}
}
