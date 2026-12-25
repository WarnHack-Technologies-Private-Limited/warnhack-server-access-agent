// Package auth — enrollment.go handles local agent enrollment with the gateway.
//
// Flow:
//  1. User generates enrollment token from dashboard (short-lived JWT)
//  2. Install script passes token to agent via --enroll flag
//  3. Agent calls POST /api/agent/local-enroll with x-enroll-token header
//  4. Gateway verifies token, generates unique agentId + signingKey
//  5. Agent saves credentials to ~/.warnhack/local-agent/agent.json
//
// SECURITY:
//   - Enrollment token expires in 10 minutes
//   - Signing key is unique per agent (not shared global secret)
//   - Credentials stored with 0600 permissions
package auth

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/local-agent/internal/config"
)

// EnrollResponse is returned by the gateway after enrollment.
type EnrollResponse struct {
	AgentID    string `json:"agentId"`
	SigningKey string `json:"signingKey"`
}

// Enroll performs local agent enrollment with the gateway.
func Enroll(cfg *config.Config) error {
	if cfg.EnrollToken == "" {
		return fmt.Errorf("enrollment token is required.\n" +
			"Get your install command from: https://terminal.warnhack.com/settings → Install")
	}

	hostname, _ := os.Hostname()
	if hostname == "" {
		hostname = "unknown"
	}

	reqBody, _ := json.Marshal(map[string]string{
		"hostname": hostname,
	})

	url := strings.TrimRight(cfg.GatewayURL, "/") + "/api/agent/local-enroll"
	slog.Info("Enrolling with gateway", "url", url, "hostname", hostname)

	req, err := http.NewRequest("POST", url, bytes.NewReader(reqBody))
	if err != nil {
		return fmt.Errorf("create enrollment request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-enroll-token", cfg.EnrollToken)

	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("enrollment request failed: %w", err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)

	if resp.StatusCode == http.StatusUnauthorized {
		return fmt.Errorf("invalid or expired enrollment token — generate a new one from the dashboard")
	}

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return fmt.Errorf("enrollment failed (HTTP %d): %s", resp.StatusCode, string(body))
	}

	var result struct {
		Success bool           `json:"success"`
		Data    EnrollResponse `json:"data"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		return fmt.Errorf("parse enrollment response: %w", err)
	}

	if !result.Success || result.Data.AgentID == "" || result.Data.SigningKey == "" {
		return fmt.Errorf("enrollment rejected by gateway")
	}

	// Save credentials to config file
	if err := cfg.SaveEnrollment(result.Data.AgentID, result.Data.SigningKey); err != nil {
		return fmt.Errorf("save enrollment credentials: %w", err)
	}

	slog.Info("Enrollment successful",
		"agentId", result.Data.AgentID,
		"configDir", cfg.ConfigDir,
	)

	return nil
}
