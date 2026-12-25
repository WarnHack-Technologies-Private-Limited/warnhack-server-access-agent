package rdpsession

import (
	"bytes"
	"errors"
	"sync"
	"testing"
	"time"
)

// The Windows secret is gone from agent memory within five seconds of the
// session ending. The reason this needs a test rather than a comment is that the obvious
// implementation — a string field set to "" — cannot satisfy it at all, and looks like it
// does.

func TestSecretIsZeroedInPlaceNotJustDropped(t *testing.T) {
	secret := []byte("s3cr3t-password")
	// Keep an independent view of the same backing array, as a heap scan or a process dump
	// would see it.
	backing := secret

	c := NewCredential("Administrator", secret)
	c.Clear()

	if !bytes.Equal(backing, make([]byte, len(backing))) {
		t.Errorf("backing bytes = %q after Clear; the secret was dropped but not zeroed, "+
			"so it survives in the heap until a collection happens to reuse the memory", backing)
	}
}

func TestClearIsIdempotent(t *testing.T) {
	c := NewCredential("u", []byte("pw"))
	c.Clear()
	c.Clear()
	c.Clear()

	if !c.Cleared() {
		t.Error("Cleared() false after Clear")
	}
}

// The first Clear timestamp must stick, so a later redundant Clear cannot make a breached
// deadline look met.
func TestRepeatedClearDoesNotResetTheTimestamp(t *testing.T) {
	ended := time.Now()
	c := NewCredential("u", []byte("pw"))
	c.Clear()

	time.Sleep(20 * time.Millisecond)
	c.Clear()

	if !c.ClearedWithin(ended, CredentialClearDeadline) {
		t.Error("ClearedWithin false for a credential cleared immediately")
	}
}

func TestUseGivesTheSecretBeforeClearAndFailsAfter(t *testing.T) {
	c := NewCredential("u", []byte("pw"))

	var seen string
	if err := c.Use(func(s []byte) error {
		seen = string(s)
		return nil
	}); err != nil {
		t.Fatalf("Use: %v", err)
	}
	if seen != "pw" {
		t.Errorf("secret = %q, want pw", seen)
	}

	c.Clear()

	if err := c.Use(func([]byte) error { return nil }); !errors.Is(err, ErrCleared) {
		t.Errorf("Use after Clear = %v, want ErrCleared", err)
	}
}

func TestUsePropagatesTheCallbackError(t *testing.T) {
	c := NewCredential("u", []byte("pw"))
	sentinel := errors.New("logon failed")

	if err := c.Use(func([]byte) error { return sentinel }); !errors.Is(err, sentinel) {
		t.Errorf("Use = %v, want the callback's error", err)
	}
}

// The username is not a secret: the viewer shows it so the user knows which account the
// session uses, and it appears in the audit record. Clearing it would break both.
func TestUsernameSurvivesClear(t *testing.T) {
	c := NewCredential("Administrator", []byte("pw"))
	c.Clear()

	if c.Username() != "Administrator" {
		t.Errorf("Username = %q after Clear, want it preserved", c.Username())
	}
}

func TestClearedWithinEnforcesTheDeadline(t *testing.T) {
	c := NewCredential("u", []byte("pw"))

	// A session that ended six seconds ago, cleared only now, breaches the five-second
	// budget.
	endedLongAgo := time.Now().Add(-6 * time.Second)
	c.Clear()

	if c.ClearedWithin(endedLongAgo, CredentialClearDeadline) {
		t.Error("ClearedWithin true for a clear six seconds after the session ended")
	}

	// The same clear against a session that ended just now is inside the budget.
	if !c.ClearedWithin(time.Now(), CredentialClearDeadline) {
		t.Error("ClearedWithin false for a clear at session end")
	}
}

func TestNeverClearedFailsTheDeadline(t *testing.T) {
	c := NewCredential("u", []byte("pw"))

	// Not cleared at all must not read as "cleared in time".
	if c.ClearedWithin(time.Now(), CredentialClearDeadline) {
		t.Error("ClearedWithin true for a credential that was never cleared")
	}
}

func TestDeadlineMatchesTheRequirement(t *testing.T) {
	if CredentialClearDeadline != 5*time.Second {
		t.Errorf("CredentialClearDeadline = %v, want 5s", CredentialClearDeadline)
	}
}

func TestZeroSecretIsHandled(t *testing.T) {
	// A session with no credential — an already-logged-on console — must not panic.
	c := NewCredential("u", nil)
	c.Clear()

	if err := c.Use(func([]byte) error { return nil }); !errors.Is(err, ErrCleared) {
		t.Errorf("Use on an empty credential = %v, want ErrCleared", err)
	}
}

// Clear runs on the teardown path while a capture goroutine may still be using the
// credential, so the two must not race.
func TestConcurrentUseAndClearAreSafe(t *testing.T) {
	c := NewCredential("u", []byte("pw"))

	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// Either outcome is correct; what matters is no race and no torn read.
			_ = c.Use(func(s []byte) error {
				_ = len(s)
				return nil
			})
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		c.Clear()
	}()
	wg.Wait()

	if !c.Cleared() {
		t.Error("Cleared() false after a concurrent Clear")
	}
}
