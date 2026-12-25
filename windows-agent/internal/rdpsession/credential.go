// Package rdpsession runs one remote desktop session on the agent: it holds the relay
// connection, drives capture into the encoder, injects input, and tears everything down.
//
// This file is only the credential holder, deliberately separated. The Windows secret has to be
// gone from agent memory five seconds after the session ends, and
// that is a property worth being able to test and reason about on its own rather than
// buried in a session loop.
package rdpsession

import (
	"errors"
	"sync"
	"time"
)

// CredentialClearDeadline is a promise: the Windows secret must be gone from
// memory within five seconds of the session ending.
const CredentialClearDeadline = 5 * time.Second

// Credential holds the Windows logon secret for one session.
//
// WHY A TYPE AND NOT A STRING FIELD. A `string` cannot be zeroed in Go — strings are
// immutable, so the bytes stay in whatever memory the runtime last put them in until a
// garbage collection happens to overwrite it, which is unbounded. That makes "cleared
// within five seconds" unprovable for a string, and a credential that lingers in a process
// dump long after its session ended is what this type is there to prevent.
//
// So the secret is stored as a []byte, zeroed in place on Clear. The Go runtime still has
// no guarantee against a copy having been made by an intermediate — reading it as a string
// anywhere would create one — so Use hands out the bytes under a lock and callers must not
// retain them.
type Credential struct {
	mu       sync.Mutex
	username string
	secret   []byte
	cleared  bool
	// clearedAt records when Clear ran, so the deadline can be asserted rather than
	// assumed.
	clearedAt time.Time
}

// ErrCleared means the credential has already been wiped.
var ErrCleared = errors.New("credential has been cleared")

// NewCredential takes ownership of secret.
//
// The caller must not retain its own reference: the whole point is that exactly one copy
// exists and it is the one Clear zeroes.
func NewCredential(username string, secret []byte) *Credential {
	return &Credential{username: username, secret: secret}
}

// Username returns the account name.
//
// Not a secret and not cleared — it is shown in the viewer so the user knows which account
// the session will use, and it is in the audit record.
func (c *Credential) Username() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.username
}

// Use passes the secret to fn under the lock.
//
// A callback rather than a getter so there is no window in which a caller holds the bytes
// while Clear runs, and no accessor that invites assigning the secret to a longer-lived
// variable. fn must not retain the slice.
func (c *Credential) Use(fn func(secret []byte) error) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cleared || c.secret == nil {
		return ErrCleared
	}
	return fn(c.secret)
}

// Clear zeroes the secret in place and marks the credential spent. Idempotent.
//
// Zeroing before dropping the reference is the load-bearing part. Setting the field to nil
// alone would leave the bytes in the heap until a collection happened to reuse that memory,
// which is not a bound — and a process dump taken in between would contain the password.
func (c *Credential) Clear() {
	c.mu.Lock()
	defer c.mu.Unlock()

	for i := range c.secret {
		c.secret[i] = 0
	}
	c.secret = nil
	if !c.cleared {
		c.cleared = true
		c.clearedAt = time.Now()
	}
}

// Cleared reports whether the secret has been wiped.
func (c *Credential) Cleared() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cleared
}

// ClearedWithin reports whether Clear ran within the deadline of the given session end.
//
// Exists so the promise is checkable rather than asserted in a comment. Used by the
// session teardown to log a breach, which would otherwise be invisible.
func (c *Credential) ClearedWithin(sessionEnded time.Time, deadline time.Duration) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.cleared {
		return false
	}
	return !c.clearedAt.After(sessionEnded.Add(deadline))
}
