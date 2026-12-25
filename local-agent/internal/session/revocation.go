// Package session provides session lifecycle management for the local agent,
// including remote revocation polling.
package session

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"time"
)

const (
	httpTimeout       = 10 * time.Second
	maxLoggedFailures = 3
)

// pollInterval is a variable for the tests.
var pollInterval = 30 * time.Second

// statusResponse is the JSON shape returned by the revocation check endpoint.
type statusResponse struct {
	Active bool `json:"active"`
}

// StartRevocationPoller starts a background goroutine that polls the revocation URL.
// If the session is revoked (active: false), it calls cancel to close the bridge.
// If the URL is empty, it's a no-op (backward compatible).
// Fail-open: the session goes on while the backend cannot be reached, and so do
// the checks. Giving up after 90 seconds, as before, meant that one network
// interruption made a session impossible to revoke.
// authToken is sent as Bearer token in the Authorization header.
func StartRevocationPoller(ctx context.Context, revocationCheckURL string, authToken string, cancel context.CancelFunc) {
	if revocationCheckURL == "" {
		slog.Debug("No revocation check URL, skipping revocation polling")
		return
	}

	go pollLoop(ctx, revocationCheckURL, authToken, cancel)
}

func pollLoop(ctx context.Context, url string, authToken string, cancel context.CancelFunc) {
	client := &http.Client{Timeout: httpTimeout}
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()

	var consecFailures int

	slog.Info("Revocation poller started", "url", url)

	for {
		select {
		case <-ctx.Done():
			slog.Info("Revocation poller stopped (context cancelled)")
			return
		case <-ticker.C:
			active, err := checkRevocation(ctx, client, url, authToken)
			if err != nil {
				consecFailures++
				if consecFailures <= maxLoggedFailures {
					slog.Warn("Revocation check failed, will try again",
						"url", url,
						"error", err,
						"consecutiveFailures", consecFailures,
					)
				}
				continue
			}

			// Successful poll resets the failure counter.
			consecFailures = 0

			if !active {
				slog.Info("Session revoked, closing bridge", "url", url)
				cancel()
				return
			}
		}
	}
}

// checkRevocation sends a GET request to the revocation URL and returns whether
// the session is still active. Returns an error if the request fails or the
// response cannot be parsed.
func checkRevocation(ctx context.Context, client *http.Client, url string, authToken string) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return false, err
	}

	// SECURITY: Auth via Authorization header (not query param)
	if authToken != "" {
		req.Header.Set("Authorization", "Bearer "+authToken)
	}

	resp, err := client.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return false, &httpError{StatusCode: resp.StatusCode}
	}

	var status statusResponse
	if err := json.NewDecoder(resp.Body).Decode(&status); err != nil {
		return false, err
	}

	return status.Active, nil
}

// httpError represents a non-200 HTTP response from the revocation endpoint.
type httpError struct {
	StatusCode int
}

func (e *httpError) Error() string {
	return "revocation check returned HTTP " + http.StatusText(e.StatusCode)
}
