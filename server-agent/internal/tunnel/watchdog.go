package tunnel

import (
	"context"
	"log/slog"
	"os"
	"runtime"
	"time"
)

// stuckAfter is how long the connection may be overdue before the agent gives
// itself up. Every step on it has a limit of its own, none longer than a
// minute, so this only passes when something never returns.
const stuckAfter = 5 * time.Minute

// giveUp ends the process, and systemd starts it again. Shells end with it, but
// nobody could reach them: a server whose agent hangs looked healthy to systemd
// and stayed offline until somebody logged in another way.
var giveUp = func() {
	stacks := make([]byte, 256<<10)
	stacks = stacks[:runtime.Stack(stacks, true)]
	slog.Error("The agent hangs and restarts itself", "goroutines", string(stacks))
	os.Exit(1)
}

// aliveFor says that the connection loop is where it should be, and when it has
// to say so again. The clock stands still while the computer sleeps.
func (c *Connector) aliveFor(d time.Duration) {
	due := time.Now().Add(d)
	c.due.Store(&due)
}

// watch gives the agent up when the connection loop is overdue by grace.
func (c *Connector) watch(ctx context.Context, every, grace time.Duration) {
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if due := c.due.Load(); due != nil && time.Since(*due) > grace {
				giveUp()
				return
			}
		}
	}
}
