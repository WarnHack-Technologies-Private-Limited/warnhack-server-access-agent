//go:build !windows

package status

import (
	"context"
	"log/slog"
)

// Serve has nothing to publish to off Windows: there is no tray. It waits for ctx so callers
// need no platform switch.
func Serve(ctx context.Context, _ *Hub, _ *slog.Logger) error {
	<-ctx.Done()
	return nil
}
