package control

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/rand"
	"strings"
	"time"

	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent/internal/enroll"
)

// The agent token lives for hours (8 by default) and is checked when the agent connects.
// It is renewed well before it expires, and again whenever the gateway answers 401: the
// gateway exchanges expired tokens too, so a PC that was switched off for a week comes back
// by itself.
//
// This agent does not keep the certificate enrollment returns, so unlike server-agent it
// has no second way back when an exchange is refused, and must not send X-Agent-Key-Proof.

// errRejected marks a dial the gateway answered with 401.
var errRejected = errors.New("gateway rejected the agent token (401)")

const (
	renewTimeout = 30 * time.Second

	// Like server-agent: credentials that keep being refused do not start working by
	// themselves, so ask rarely. The only exception to the 60-second reconnect ceiling.
	refusalsBeforeSlowRetry = 10
	slowRetry               = 15 * time.Minute
)

// Variables for the tests.
var (
	renewRetryBase = time.Minute
	renewRetryMax  = 15 * time.Minute
)

// rejectionState tracks consecutive 401s.
type rejectionState struct {
	refused int  // renewals the gateway refused
	renewed bool // the token was already renewed, and rejected again
}

// handleRejection renews the token after a 401. It returns whether to start the backoff over,
// and how long to wait before the next connection.
func (c *Client) handleRejection(ctx context.Context, st *rejectionState, delay time.Duration) (bool, time.Duration) {
	err := errors.New("renewal is not set up")
	if c.cfg.RotateToken != nil {
		err = c.renewToken(ctx)
	}
	switch {
	case err == nil:
		st.refused = 0
		// Once only: a gateway that hands out tokens it then rejects must not be asked in a
		// tight loop.
		first := !st.renewed
		st.renewed = true
		if first {
			delay = jitter(time.Second)
		}
		return first, delay
	case ctx.Err() != nil:
		return false, delay
	case errors.Is(err, enroll.ErrAgentTokenRejected) || c.cfg.RotateToken == nil:
		st.refused++
		c.log.Error("the gateway rejects this agent and will not renew its token: enroll it again with a new install command",
			"agentId", c.cfg.AgentID, "refusals", st.refused)
		if st.refused >= refusalsBeforeSlowRetry {
			delay = jitter(slowRetry)
		}
	default:
		c.log.Warn("could not renew the agent token, will try again", "error", err.Error())
	}
	return false, delay
}

// renewLoop renews the token ahead of its expiry for as long as one connection lasts.
func (c *Client) renewLoop(ctx context.Context) {
	wait, ok := c.untilRenewal(time.Now())
	if !ok {
		c.log.Warn("the agent token has no readable lifetime, renewing it only when it is rejected")
		return
	}
	for failures := 0; ; {
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}

		err := c.renewToken(ctx)
		switch {
		case err == nil:
			failures = 0
			if wait, ok = c.untilRenewal(time.Now()); !ok {
				return
			}
		case ctx.Err() != nil:
			return
		default:
			// Not urgent: an expired token can still be exchanged, and this connection
			// does not depend on it.
			wait = jitter(min(renewRetryBase<<min(failures, 10), renewRetryMax))
			failures++
			c.log.Warn("could not renew the agent token ahead of time",
				"error", err.Error(), "retryInSeconds", int(wait.Seconds()))
		}
	}
}

// renewToken exchanges the token, uses the new one from now on, and saves it.
func (c *Client) renewToken(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, renewTimeout)
	defer cancel()
	token, err := c.cfg.RotateToken(ctx, c.cfg.AgentToken)
	if err != nil {
		return err
	}
	c.cfg.AgentToken = token
	c.tokenSince = time.Now()
	c.log.Info("agent token renewed")

	if c.cfg.SaveToken != nil {
		if err := c.cfg.SaveToken(token); err != nil {
			// The token on disk can still be exchanged after a restart.
			c.log.Error("could not save the renewed agent token", "error", err.Error())
		}
	}
	return nil
}

// untilRenewal is the wait until 75% of the token's life has passed, plus up to 10% of it at
// random so that agents that were started together do not ask together.
//
// Only the token this process started with is measured with the PC's clock, which may be
// wrong. Without that distinction, a clock that runs ahead would make every new token look
// expired and renew in a loop.
func (c *Client) untilRenewal(now time.Time) (time.Duration, bool) {
	issued, expires, ok := tokenTimes(c.cfg.AgentToken)
	life := expires.Sub(issued)
	if !ok || life <= 0 {
		return 0, false
	}
	if !c.tokenSince.IsZero() {
		issued = c.tokenSince
	}
	due := min(max(life*3/4-now.Sub(issued), 0), life*3/4)
	return due + time.Duration(rand.Float64()*float64(life)/10), true
}

// tokenTimes reads the issue and expiry times of a JWT without verifying it. That is enough
// for scheduling: the gateway decides whether the token is valid.
func tokenTimes(token string) (issued, expires time.Time, ok bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return issued, expires, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return issued, expires, false
	}
	var claims struct {
		Iat int64 `json:"iat"`
		Exp int64 `json:"exp"`
	}
	if json.Unmarshal(raw, &claims) != nil || claims.Iat == 0 || claims.Exp == 0 {
		return issued, expires, false
	}
	return time.Unix(claims.Iat, 0), time.Unix(claims.Exp, 0), true
}

// jitter adds up to 20%, never less than d, like internal/backoff.
func jitter(d time.Duration) time.Duration {
	return d + time.Duration(rand.Float64()*0.2*float64(d))
}
