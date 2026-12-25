module github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent

go 1.26.12

// The Win32 calls that Go itself does not offer.
require golang.org/x/sys v0.51.0

// gorilla/websocket carries both outbound connections: the gateway control connection
// and the per-session relay data connection. Pinned to the same v1.5.3 that
// server-agent, local-agent and the relay already use — one WebSocket
// implementation across the fleet means one set of behaviours to reason about when a
// connection misbehaves.
require github.com/gorilla/websocket v1.5.3
