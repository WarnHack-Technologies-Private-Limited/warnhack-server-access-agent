// Package auth validates JWT-signed configurations from the gateway.
// The signed config contains SSH connection details with a 30-second expiry.
package auth

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// SSHConfig holds the decrypted SSH connection details from the signed config.
type SSHConfig struct {
	Host       string `json:"host"`
	Port       int    `json:"port"`
	Username   string `json:"username"`
	PrivateKey string `json:"privateKey"`
	Password   string `json:"password"`
	Cols       int    `json:"cols"`
	Rows       int    `json:"rows"`
}

// SessionConfig wraps SSHConfig with additional session-level fields
// parsed from the signed config JWT. All additional fields are optional
// for backward compatibility with older backend versions.
type SessionConfig struct {
	SSH                *SSHConfig
	SessionID          string // from top-level "sessionId" claim
	HostKeyFingerprint string // empty = the host key is not checked
	RevocationCheckURL string // empty = no polling (backward compatible)

	// Direct connectivity — optional, present when backend supports direct mode
	DirectToken          string // JWT for authenticating with server agent
	ServerAgentHost      string // Server agent's direct listener address
	ServerAgentPort      int    // Server agent's direct listener port
	ServerAgentCertFP    string // SHA-256 fingerprint of server agent's TLS cert
	FallbackSessionToken string // Cloud relay fallback token

	// Relay URL (Strategy 3) — optional, backend-mediated byte pipe fallback
	RelayURL string // WSS URL for relay when direct TLS fails
}

// ConnectMessage is the first WebSocket message from the browser.
type ConnectMessage struct {
	SignedConfig string `json:"signedConfig"`
	Cols         int    `json:"cols"`
	Rows         int    `json:"rows"`
}

// ValidateSignedConfig verifies the JWT signature, expiry, and extracts SSH details
// along with optional session-level fields (hostKeyFingerprint, revocationCheckUrl, sessionId).
func ValidateSignedConfig(signedConfig, secret string) (*SessionConfig, error) {
	if secret == "" {
		return nil, fmt.Errorf("signing secret not configured")
	}

	token, err := jwt.Parse(signedConfig, func(token *jwt.Token) (interface{}, error) {
		if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
		}
		return []byte(secret), nil
	})

	if err != nil {
		return nil, fmt.Errorf("invalid token: %w", err)
	}

	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok || !token.Valid {
		return nil, fmt.Errorf("invalid claims")
	}

	// Check expiry manually for better error messages
	exp, err := claims.GetExpirationTime()
	if err != nil || exp == nil {
		return nil, fmt.Errorf("missing expiration")
	}
	if time.Now().After(exp.Time) {
		return nil, fmt.Errorf("config expired %s ago (30s expiry)", time.Since(exp.Time).Round(time.Second))
	}

	// Extract SSH config from claims
	configData, ok := claims["config"]
	if !ok {
		return nil, fmt.Errorf("missing 'config' claim")
	}

	configJSON, err := json.Marshal(configData)
	if err != nil {
		return nil, fmt.Errorf("invalid config data: %w", err)
	}

	var sshCfg SSHConfig
	if err := json.Unmarshal(configJSON, &sshCfg); err != nil {
		return nil, fmt.Errorf("parse SSH config: %w", err)
	}

	if sshCfg.Host == "" || sshCfg.Username == "" {
		return nil, fmt.Errorf("incomplete SSH config: host and username required")
	}

	if sshCfg.Port == 0 {
		sshCfg.Port = 22
	}

	// Parse optional top-level session fields (backward-compatible: missing = empty string)
	sessionID, _ := claims["sessionId"].(string)
	hostKeyFingerprint, _ := claims["hostKeyFingerprint"].(string)
	revocationCheckURL, _ := claims["revocationCheckUrl"].(string)

	// Parse optional direct connectivity fields
	directToken, _ := claims["directToken"].(string)
	serverAgentHost, _ := claims["serverAgentHost"].(string)
	serverAgentPort := 0
	if p, ok := claims["serverAgentPort"].(float64); ok {
		serverAgentPort = int(p)
	}
	serverAgentCertFP, _ := claims["serverAgentCertFingerprint"].(string)
	fallbackSessionToken, _ := claims["fallbackSessionToken"].(string)
	relayURL, _ := claims["relayUrl"].(string)

	return &SessionConfig{
		SSH:                  &sshCfg,
		SessionID:            sessionID,
		HostKeyFingerprint:   hostKeyFingerprint,
		RevocationCheckURL:   revocationCheckURL,
		DirectToken:          directToken,
		ServerAgentHost:      serverAgentHost,
		ServerAgentPort:      serverAgentPort,
		ServerAgentCertFP:    serverAgentCertFP,
		FallbackSessionToken: fallbackSessionToken,
		RelayURL:             relayURL,
	}, nil
}
