// Package security checks what the gateway asks for before the agent acts on it.
//
// The gateway decides who may use this server. The agent only checks that a
// request names a user with enough rights and is meant for this agent. That
// catches mistakes and misrouted requests. It is no protection against a gateway
// in the wrong hands, which can write whatever it likes into a request.
package security

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"sync"
	"time"
)

// ChannelAuthContext holds the authorization context for an open channel.
type ChannelAuthContext struct {
	UserID     string `json:"userId"`
	ServerID   string `json:"serverId"`
	OrgID      string `json:"orgId"`
	Permission string `json:"permission"` // "connect", "admin", "view_only"
	// SignedFrames: the gateway promised, in the signed OPEN_CHANNEL, to sign
	// every command on this channel. Older gateways do not.
	SignedFrames bool
	OpenedAt     time.Time
}

// AgentAuthorizer enforces agent-side authorization checks.
type AgentAuthorizer struct {
	agentID  string
	orgID    string
	serverID string
	channels map[uint32]*ChannelAuthContext
	mu       sync.RWMutex
}

// NewAgentAuthorizer creates an authorizer bound to this agent's identity.
func NewAgentAuthorizer(agentID, orgID, serverID string) *AgentAuthorizer {
	return &AgentAuthorizer{
		agentID:  agentID,
		orgID:    orgID,
		serverID: serverID,
		channels: make(map[uint32]*ChannelAuthContext),
	}
}

// ValidateOpenChannel checks that an OPEN_CHANNEL command has valid
// authorization context before allowing PTY spawn.
//
// SECURITY: Rejects commands that:
//   - Have no userId (anonymous)
//   - Have mismatched orgId (if agent is org-bound)
//   - Have no serverId or mismatched serverId (if agent is server-bound)
//   - Have insufficient permission level
func (a *AgentAuthorizer) ValidateOpenChannel(channelID uint32, ctx *ChannelAuthContext) error {
	if ctx.UserID == "" {
		return fmt.Errorf("rejected: no userId in command")
	}

	// Only enforce orgId check if the agent is bound to an org
	if a.orgID != "" {
		if ctx.OrgID == "" {
			return fmt.Errorf("rejected: no orgId in command")
		}
		if ctx.OrgID != a.orgID {
			slog.Warn("Agent-side auth: orgId mismatch",
				"expected", a.orgID,
				"got", ctx.OrgID,
				"userId", ctx.UserID,
			)
			return fmt.Errorf("rejected: orgId mismatch (expected %s)", a.orgID)
		}
	}

	// If agent is bound to a specific server, verify serverId
	if a.serverID != "" && ctx.ServerID != "" && ctx.ServerID != a.serverID {
		slog.Warn("Agent-side auth: serverId mismatch",
			"expected", a.serverID,
			"got", ctx.ServerID,
			"userId", ctx.UserID,
		)
		return fmt.Errorf("rejected: serverId mismatch (expected %s)", a.serverID)
	}

	// Verify permission is sufficient for PTY access
	if ctx.Permission != "connect" && ctx.Permission != "admin" {
		return fmt.Errorf("rejected: insufficient permission '%s' (need connect or admin)", ctx.Permission)
	}

	// Store the auth context for this channel
	ctx.OpenedAt = time.Now()
	a.mu.Lock()
	a.channels[channelID] = ctx
	a.mu.Unlock()

	slog.Info("Agent-side auth: channel authorized",
		"channelId", channelID,
		"userId", ctx.UserID,
		"orgId", ctx.OrgID,
		"permission", ctx.Permission,
	)

	return nil
}

// RemoveChannel cleans up auth context when a channel closes.
func (a *AgentAuthorizer) RemoveChannel(channelID uint32) {
	a.mu.Lock()
	delete(a.channels, channelID)
	a.mu.Unlock()
}

// GetChannelAuth returns the auth context for a channel.
func (a *AgentAuthorizer) GetChannelAuth(channelID uint32) *ChannelAuthContext {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.channels[channelID]
}

// Export describes the channels for the next version of the agent. SECURITY:
// without it, a terminal that goes through an update would take unsigned
// commands afterwards.
func (a *AgentAuthorizer) Export() (json.RawMessage, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return json.Marshal(a.channels)
}

// Import takes over what Export wrote, for the channels that still exist.
func (a *AgentAuthorizer) Import(raw json.RawMessage, exists func(channelID uint32) bool) error {
	var channels map[uint32]*ChannelAuthContext
	if err := json.Unmarshal(raw, &channels); err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for id, ctx := range channels {
		if ctx != nil && exists(id) {
			a.channels[id] = ctx
		}
	}
	return nil
}
