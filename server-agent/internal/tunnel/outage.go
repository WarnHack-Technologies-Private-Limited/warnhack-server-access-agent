package tunnel

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"syscall"
	"time"

	"github.com/gorilla/websocket"
)

// refusedDial is an answer to the dial that was not a WebSocket.
type refusedDial struct{ status int }

func (e *refusedDial) Error() string { return fmt.Sprintf("HTTP %d", e.status) }

// outage is a time without the gateway: how it began, and what kept it going.
// It is told to the gateway afterwards, which knows only that we were gone.
type outage struct {
	since time.Time
	cause string
	tries int    // failed dials
	last  string // why the latest of them failed
}

func (o *outage) add(err error) {
	if o.since.IsZero() {
		o.since, o.cause = time.Now(), causeOf(err)
		return
	}
	o.tries++
	o.last = causeOf(err)
}

func (o *outage) active() bool { return !o.since.IsZero() }

// header is what the gateway reads (backend, agentConnectMeta.ts).
func (o *outage) header() string {
	s := fmt.Sprintf("seconds=%d cause=%s tries=%d", int(time.Since(o.since).Round(time.Second).Seconds()), o.cause, o.tries)
	if o.last != "" {
		s += " last=" + o.last
	}
	return s
}

// causeOf puts an error into one word.
func causeOf(err error) string {
	var refused *refusedDial
	var closed *websocket.CloseError
	var dns *net.DNSError
	var timeout net.Error
	switch {
	case errors.As(err, &refused):
		return fmt.Sprintf("http-%d", refused.status)
	case errors.As(err, &closed):
		return fmt.Sprintf("closed-%d", closed.Code)
	case errors.As(err, &dns):
		return "dns"
	case errors.Is(err, syscall.ECONNRESET), errors.Is(err, syscall.EPIPE):
		return "reset"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "refused"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &timeout) && timeout.Timeout():
		return "timeout"
	}
	return "other"
}

// retryAfter are the first waits. Most outages are over within seconds: a proxy
// that let go of the connection, or an update of the gateway.
var retryAfter = []time.Duration{
	500 * time.Millisecond, time.Second, time.Second, 2 * time.Second, 2 * time.Second, 3 * time.Second,
}

// maxRetryAfter bounds the wait when the gateway stays away. The gateway counts
// on it: after a start it waits for its agents before it reports any as lost.
const maxRetryAfter = time.Minute

// backoff is how long to wait before dial number attempt, counted from 1. The
// first waits are spread wide, because all agents lose the gateway together.
func backoff(attempt int) time.Duration {
	attempt = max(attempt, 1)
	spread := 0.5
	var d time.Duration
	if attempt <= len(retryAfter) {
		d = retryAfter[attempt-1]
	} else {
		spread = 0.25
		d = min(3*time.Second<<min(attempt-len(retryAfter), 10), maxRetryAfter)
	}
	return d + time.Duration(float64(d)*spread*(2*rand.Float64()-1))
}
