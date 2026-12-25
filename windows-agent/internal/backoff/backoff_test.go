package backoff

import (
	"testing"
	"time"
)

// Start at 1s, double after each failed attempt, cap at 60s.
func TestBaseSchedule(t *testing.T) {
	want := []time.Duration{
		1 * time.Second,
		2 * time.Second,
		4 * time.Second,
		8 * time.Second,
		16 * time.Second,
		32 * time.Second,
		60 * time.Second, // 64s doubled, clamped to the 60s maximum
		60 * time.Second,
		60 * time.Second,
	}
	for attempt, expected := range want {
		if got := Base(attempt); got != expected {
			t.Errorf("Base(%d) = %v, want %v", attempt, got, expected)
		}
	}
}

func TestBaseNeverExceedsMaximum(t *testing.T) {
	// Guards against a shift overflow producing a negative or wrapped duration at
	// a high attempt count. The Linux agent's backoff() carries an explicit
	// `if d <= 0` safety net for exactly this; clamping the exponent removes the
	// need for one.
	for attempt := 0; attempt < 1000; attempt++ {
		d := Base(attempt)
		if d <= 0 {
			t.Fatalf("Base(%d) = %v, must be positive", attempt, d)
		}
		if d > maxDelay {
			t.Fatalf("Base(%d) = %v, exceeds maximum %v", attempt, d, maxDelay)
		}
	}
}

func TestBaseHandlesNegativeAttempt(t *testing.T) {
	if got := Base(-1); got != baseDelay {
		t.Errorf("Base(-1) = %v, want %v", got, baseDelay)
	}
}

// Jitter is up to 20 percent of the current delay.
// One-sided: the delay must never fall below the scheduled base.
func TestJitterBounds(t *testing.T) {
	for attempt := 0; attempt <= 8; attempt++ {
		base := Base(attempt)

		lowest := delayWith(attempt, func() float64 { return 0.0 })
		if lowest != base {
			t.Errorf("attempt %d: zero jitter = %v, want exactly the base %v", attempt, lowest, base)
		}

		highest := delayWith(attempt, func() float64 { return 1.0 })
		wantHighest := base + time.Duration(float64(base)*0.20)
		if highest != wantHighest {
			t.Errorf("attempt %d: max jitter = %v, want %v", attempt, highest, wantHighest)
		}
		if highest > base+base/5 {
			t.Errorf("attempt %d: max jitter %v exceeds base+20%% (%v)", attempt, highest, base+base/5)
		}
	}
}

// Sampling test over the real source, asserting the invariant that matters: a
// delay is always in [base, base*1.2].
func TestDelayStaysWithinBoundsWhenSampled(t *testing.T) {
	for attempt := 0; attempt <= 6; attempt++ {
		base := Base(attempt)
		upper := base + time.Duration(float64(base)*jitterFrac)
		for i := 0; i < 2000; i++ {
			d := Delay(attempt)
			if d < base || d > upper {
				t.Fatalf("Delay(%d) = %v, outside [%v, %v]", attempt, d, base, upper)
			}
		}
	}
}

// The Linux server agent's schedule is ±25% two-sided. This test documents the
// difference so nobody "unifies" the two implementations without noticing that
// doing so breaks the rules in backoff.go.
func TestScheduleDiffersFromLinuxAgent(t *testing.T) {
	if jitterFrac != 0.20 {
		t.Fatalf("jitterFrac = %v, want 0.20, not the Linux agent's 0.25", jitterFrac)
	}
	base := Base(3)
	for i := 0; i < 1000; i++ {
		if d := Delay(3); d < base {
			t.Fatalf("Delay(3) = %v is below the base %v — jitter must be one-sided", d, base)
		}
	}
}
