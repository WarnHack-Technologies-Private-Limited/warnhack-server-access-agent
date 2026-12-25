// Package enroll registers the Windows agent with the backend.
//
// One POST to /api/agent/register, carrying an install token and the platform metadata
// the RDP capability gate reads. The response is the agent's identity and credentials,
// which the caller persists.
//
// The install token is a header, never a query parameter or a body field. It is a
// bearer credential with a one-hour life, and a URL is logged by every proxy, browser
// history and access log between here and the backend — the project removed
// query-parameter auth for exactly that reason.
package enroll

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// OsFamily values. The gateway knows the same.
const (
	OsFamilyWindows = "windows"
	OsFamilyLinux   = "linux"
)

// Capability values. The gateway knows the same.
const (
	CapabilityPTY     = "pty"
	CapabilityFiles   = "files"
	CapabilityMetrics = "metrics"
	CapabilityRDP     = "rdp"
)

// Platform is the metadata the backend stores against the agent.
type Platform struct {
	OsFamily  string `json:"osFamily"`
	OsVersion string `json:"osVersion"`
	OsBuild   string `json:"osBuild,omitempty"`
	Arch      string `json:"arch"`
	// Capabilities must list `rdp` ONLY when a usable capture stack was found. It is
	// never inferred from osFamily: a Windows host with no capturable display surface
	// cannot serve a desktop session, and claiming otherwise means the control plane
	// offers sessions that always fail.
	Capabilities []string `json:"capabilities"`
}

// Validate rejects a platform the backend would refuse or, worse, silently misread.
func (p Platform) Validate() error {
	switch p.OsFamily {
	case OsFamilyWindows, OsFamilyLinux:
	default:
		return fmt.Errorf("osFamily must be windows or linux, got %q", p.OsFamily)
	}
	if p.OsVersion == "" {
		return errors.New("osVersion is required")
	}
	switch p.Arch {
	case "amd64", "arm64":
	default:
		return fmt.Errorf("arch must be amd64 or arm64, got %q", p.Arch)
	}
	for _, c := range p.Capabilities {
		switch c {
		case CapabilityPTY, CapabilityFiles, CapabilityMetrics, CapabilityRDP:
		default:
			// A typo here would be accepted as "some capability" by a permissive backend
			// and read as "not rdp" by the gate, which presents as a host that is online
			// and simply never offers desktop sessions.
			return fmt.Errorf("unknown capability %q", c)
		}
	}
	return nil
}

// HasRDP reports whether this platform advertises desktop capability.
func (p Platform) HasRDP() bool {
	for _, c := range p.Capabilities {
		if c == CapabilityRDP {
			return true
		}
	}
	return false
}

// Request is the enrollment payload.
type Request struct {
	Hostname string    `json:"hostname"`
	OrgID    string    `json:"orgId,omitempty"`
	ServerID string    `json:"serverId,omitempty"`
	Platform *Platform `json:"platform,omitempty"`
	// Metadata carries the agent version, matching what the Linux agent sends.
	Metadata map[string]any `json:"metadata,omitempty"`
}

// Credentials is what the backend returns.
type Credentials struct {
	AgentID           string `json:"agentId"`
	AgentToken        string `json:"agentToken"`
	CommandSigningKey string `json:"commandSigningKey"`
	ClientCert        string `json:"clientCert"`
	ClientKey         string `json:"clientKey"`
	CACert            string `json:"caCert"`
}

// response is the envelope the backend wraps credentials in.
type response struct {
	Success bool         `json:"success"`
	Token   string       `json:"token"`
	Data    *Credentials `json:"data"`
	Error   string       `json:"error"`
}

// Errors callers distinguish.
var (
	// ErrTokenRejected means the install token was invalid or expired. The remedy is a
	// new token from the dashboard, so retrying with this one is pointless — which is
	// why it is not lumped in with a transient failure.
	ErrTokenRejected = errors.New("install token was rejected; generate a new one from the dashboard")

	// ErrRateLimited means the backend's registration limiter refused. Retryable, after
	// a wait.
	ErrRateLimited = errors.New("registration rate limited")

	// ErrAgentTokenRejected means the gateway will not exchange the agent's token: the
	// agent was revoked, or the token cannot be verified. Only enrolling again helps.
	ErrAgentTokenRejected = errors.New("the gateway refused to renew the agent token")

	// ErrTransient covers anything worth retrying with backoff.
	ErrTransient = errors.New("transient enrollment failure")
)

// Client enrolls the agent.
type Client struct {
	baseURL string
	http    *http.Client
}

// NewClient builds an enrollment client.
//
// The timeout is generous compared with the rest of the agent: registration issues an
// mTLS certificate on the backend, which is slower than an ordinary request, and a
// too-tight timeout turns a working install into a retry loop.
func NewClient(baseURL string, timeout time.Duration) (*Client, error) {
	if baseURL == "" {
		return nil, errors.New("gateway URL is required")
	}
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	return &Client{
		baseURL: strings.TrimRight(baseURL, "/"),
		http:    &http.Client{Timeout: timeout},
	}, nil
}

// Register enrolls the agent and returns its credentials.
func (c *Client) Register(ctx context.Context, installToken string, req Request) (*Credentials, error) {
	if installToken == "" {
		return nil, fmt.Errorf("%w: no install token supplied", ErrTokenRejected)
	}
	if req.Hostname == "" {
		return nil, errors.New("hostname is required")
	}
	if req.Platform != nil {
		if err := req.Platform.Validate(); err != nil {
			// Refused locally rather than sent. A rejected enrollment is harder to
			// diagnose from the agent side than a validation error naming the field.
			return nil, fmt.Errorf("platform metadata invalid: %w", err)
		}
	}

	body, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("encode registration: %w", err)
	}

	httpReq, err := http.NewRequestWithContext(
		ctx, http.MethodPost, c.baseURL+"/api/agent/register", bytes.NewReader(body),
	)
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	// Header, not URL. See the package comment.
	httpReq.Header.Set("x-install-token", installToken)

	resp, err := c.http.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrTransient, err)
	}
	defer resp.Body.Close()

	// Bounded read: an unbounded ReadAll against a hostile or misbehaving endpoint is an
	// out-of-memory waiting to happen on a host we do not control.
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("%w: reading response: %v", ErrTransient, err)
	}

	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return nil, ErrTokenRejected
	case resp.StatusCode == http.StatusTooManyRequests:
		return nil, ErrRateLimited
	case resp.StatusCode >= 500:
		return nil, fmt.Errorf("%w: backend returned %d", ErrTransient, resp.StatusCode)
	case resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK:
		// A 4xx that is not an auth failure means the request itself is wrong. Retrying
		// an unchanged malformed request forever is worse than stopping.
		return nil, fmt.Errorf("registration refused with %d: %s", resp.StatusCode, snippet(raw))
	}

	var parsed response
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, fmt.Errorf("%w: undecodable response: %v", ErrTransient, err)
	}
	if !parsed.Success || parsed.Data == nil {
		return nil, fmt.Errorf("registration unsuccessful: %s", parsed.Error)
	}

	creds := *parsed.Data
	// The backend returns the token both at the envelope's top level and inside data.
	// Preferring the envelope matches the Linux agent; falling back covers a response
	// shape that only populates one.
	if parsed.Token != "" {
		creds.AgentToken = parsed.Token
	}

	if creds.AgentID == "" || creds.AgentToken == "" {
		// A "successful" response missing either is unusable, and accepting it would
		// leave the agent looping on a connection it can never authenticate.
		return nil, errors.New("registration returned no agent id or token")
	}
	return &creds, nil
}

// RotateToken exchanges the agent's token for a fresh one. The gateway also accepts an
// expired token here, so an agent that was offline when it should have renewed recovers.
func (c *Client) RotateToken(ctx context.Context, current string) (string, error) {
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/api/agent/rotate-token", nil)
	if err != nil {
		return "", fmt.Errorf("build request: %w", err)
	}
	httpReq.Header.Set("Authorization", "Bearer "+current)

	resp, err := c.http.Do(httpReq)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrTransient, err)
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized:
		return "", ErrAgentTokenRejected
	default:
		return "", fmt.Errorf("%w: backend returned %d", ErrTransient, resp.StatusCode)
	}

	var parsed response
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&parsed); err != nil {
		return "", fmt.Errorf("%w: undecodable response: %v", ErrTransient, err)
	}
	if !parsed.Success || parsed.Token == "" {
		return "", fmt.Errorf("%w: no token in the response", ErrTransient)
	}
	return parsed.Token, nil
}

// snippet trims an error body for a log line, so a large HTML error page does not end up
// in the agent's log verbatim.
func snippet(b []byte) string {
	const max = 200
	s := strings.TrimSpace(string(b))
	if len(s) > max {
		return s[:max] + "..."
	}
	return s
}
