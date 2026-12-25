// Package security provides rate limiting and origin checking
// for the localhost WebSocket server.
package security

import (
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// RateLimiter tracks connection attempts per minute.
type RateLimiter struct {
	maxPerMinute int
	attempts     []time.Time
	mu           sync.Mutex
}

// NewRateLimiter creates a rate limiter.
func NewRateLimiter(maxPerMinute int) *RateLimiter {
	return &RateLimiter{
		maxPerMinute: maxPerMinute,
		attempts:     make([]time.Time, 0),
	}
}

// Allow returns true if the connection is within rate limits.
func (r *RateLimiter) Allow() bool {
	r.mu.Lock()
	defer r.mu.Unlock()

	now := time.Now()
	cutoff := now.Add(-1 * time.Minute)

	// Prune old entries
	valid := r.attempts[:0]
	for _, t := range r.attempts {
		if t.After(cutoff) {
			valid = append(valid, t)
		}
	}
	r.attempts = valid

	if len(r.attempts) >= r.maxPerMinute {
		return false
	}

	r.attempts = append(r.attempts, now)
	return true
}

// SessionCounter tracks concurrent sessions.
type SessionCounter struct {
	max     int
	current int
	mu      sync.Mutex
}

// NewSessionCounter creates a session counter.
func NewSessionCounter(max int) *SessionCounter {
	return &SessionCounter{max: max}
}

// Acquire increments the counter. Returns error if at max.
func (s *SessionCounter) Acquire() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.current >= s.max {
		return fmt.Errorf("max concurrent sessions reached (%d)", s.max)
	}
	s.current++
	return nil
}

// Release decrements the counter.
func (s *SessionCounter) Release() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.current > 0 {
		s.current--
	}
}

// Count returns the current session count.
func (s *SessionCounter) Count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.current
}

// CheckOrigin validates that WebSocket connections come from allowed origins.
func CheckOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true // Allow no-origin (e.g. CLI tools)
	}

	allowed := []string{
		"http://localhost",
		"https://localhost",
		"http://127.0.0.1",
		"https://127.0.0.1",
		"https://terminal.warnhack.com",
	}

	// Allow extra origins from environment variable (comma-separated)
	if extra := os.Getenv("ALLOWED_ORIGINS"); extra != "" {
		for _, o := range strings.Split(extra, ",") {
			o = strings.TrimSpace(o)
			if o != "" {
				allowed = append(allowed, o)
			}
		}
	}

	origin = strings.TrimRight(origin, "/")
	for _, a := range allowed {
		if origin == a || strings.HasPrefix(origin, a+":") {
			return true
		}
	}

	slog.Warn("Rejected non-localhost origin", "origin", origin)
	return false
}
