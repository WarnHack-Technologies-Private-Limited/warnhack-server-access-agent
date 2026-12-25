// Package backoff implements the reconnect delay schedule.
//
// The rules: one reconnection attempt in flight
// at a time, starting at a 1 second delay, doubling the delay after each failed
// attempt up to a maximum delay of 60 seconds, applying random jitter of up to 20
// percent of the current delay, and retrying without a limit on the number of
// attempts.
//
// This is NOT the same schedule as server-agent/internal/tunnel/connector.go's
// backoff(), which applies ±25% jitter. That function would fail this requirement
// twice over: the jitter magnitude is wrong, and being two-sided it can return a
// delay below the base, which "up to 20 percent of the current delay" does not
// permit. Do not replace this with a call to that one.
package backoff

import (
	"math/rand"
	"time"
)

const (
	baseDelay  = 1 * time.Second
	maxDelay   = 60 * time.Second
	jitterFrac = 0.20
)

// Delay returns the wait before reconnect attempt n, where n is zero-based:
// Delay(0) is the wait before the first retry.
//
// The returned value is in [base, base*1.2] where base is the doubled-and-capped
// delay for that attempt. Jitter is added, never subtracted, so the delay never
// undercuts the schedule — the point of backoff is to reduce load on a struggling
// gateway, and a negative jitter works against that.
func Delay(attempt int) time.Duration {
	return delayWith(attempt, rand.Float64)
}

// Base returns the un-jittered delay for an attempt. Exported for tests and for
// logging, so a log line can state the schedule rather than the sampled value.
func Base(attempt int) time.Duration {
	if attempt < 0 {
		attempt = 0
	}
	// Shift by attempt, but stop before overflowing the shift. 2^6 = 64s already
	// exceeds the 60s cap, so anything past attempt 6 is clamped anyway.
	if attempt > 6 {
		return maxDelay
	}
	d := baseDelay << uint(attempt)
	if d > maxDelay {
		return maxDelay
	}
	return d
}

// delayWith is Delay with an injectable source, so tests can pin the jitter to
// its bounds instead of sampling and hoping.
func delayWith(attempt int, float64Source func() float64) time.Duration {
	base := Base(attempt)
	jitter := time.Duration(float64(base) * jitterFrac * float64Source())
	return base + jitter
}
