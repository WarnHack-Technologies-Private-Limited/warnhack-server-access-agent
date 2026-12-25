// Package auth handles agent registration with the WarnHack gateway.
//
//  1. The agent sends the install token made for one user and one server. The
//     gateway answers with an access token (JWT), a certificate with its private
//     key, and the key to check commands.
//  2. The agent uses the access token for all other calls, and renews it.
//
// The older way with a secret that all agents share is still here for gateways
// that accept it. WarnHack's own does not.
//
// SECURITY:
//   - Install token sent via header (not body)
//   - JWT stored encrypted in config file
//   - mTLS certificates saved with restrictive permissions
//   - Command signing key for command verification
package auth

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/server-agent/internal/config"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/server-agent/internal/updater"
)

// RegistrationRequest is the body sent to the gateway.
type RegistrationRequest struct {
	Hostname string                 `json:"hostname"`
	OrgID    string                 `json:"orgId,omitempty"`
	ServerID string                 `json:"serverId,omitempty"`
	Metadata map[string]interface{} `json:"metadata,omitempty"`
}

// RegistrationResponse is returned by the gateway after registration.
type RegistrationResponse struct {
	AgentID           string `json:"agentId"`
	Token             string `json:"agentToken"`
	WsEndpoint        string `json:"wsEndpoint"`
	ClientCert        string `json:"clientCert"`
	ClientKey         string `json:"clientKey"`
	CACert            string `json:"caCert"`
	CommandSigningKey string `json:"commandSigningKey"`
}

// Register performs agent registration with the gateway.
//
// Supports two flows:
//  1. Install token (preferred): Uses x-install-token header.
//     Token contains userId + orgId, binds agent to the correct user.
//  2. Legacy: Uses x-agent-registration-secret header (global secret).
func Register(cfg *config.Config) error {
	// Prefer install token over legacy registration secret
	installToken := cfg.InstallToken
	registrationSecret := cfg.AgentToken

	if installToken == "" && registrationSecret == "" {
		return fmt.Errorf("INSTALL_TOKEN or AGENT_TOKEN is required for registration.\n" +
			"Get your install command from: https://terminal.warnhack.com/settings → Install")
	}

	// Persist the registration secret for auto-re-registration (legacy only)
	if installToken == "" {
		cfg.RegistrationSecret = registrationSecret
	}

	reqBody := RegistrationRequest{
		Hostname: cfg.AgentName,
		OrgID:    cfg.OrgID,
		ServerID: cfg.ServerID,
		Metadata: buildRegistrationMetadata(),
	}

	data, err := json.Marshal(reqBody)
	if err != nil {
		return fmt.Errorf("marshal registration request: %w", err)
	}

	url := strings.TrimRight(cfg.GatewayURL, "/") + "/api/agent/register"
	slog.Info("Registering with gateway", "url", url, "hostname", cfg.AgentName)

	req, err := http.NewRequest("POST", url, bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("create registration request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	// SECURITY: Use install token (per-user) or fall back to legacy secret (global)
	if installToken != "" {
		req.Header.Set("x-install-token", installToken)
		slog.Info("Using install token for registration (per-user binding)")
	} else {
		req.Header.Set("x-agent-registration-secret", registrationSecret)
		slog.Info("Using legacy registration secret")
	}

	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("registration request failed: %w", err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)

	if resp.StatusCode == http.StatusUnauthorized {
		return fmt.Errorf("invalid registration secret — check AGENT_REGISTRATION_SECRET")
	}

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return fmt.Errorf("registration failed (HTTP %d): %s", resp.StatusCode, string(body))
	}

	var result struct {
		Success bool                 `json:"success"`
		Token   string               `json:"token"`
		Data    RegistrationResponse `json:"data"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		return fmt.Errorf("parse registration response: %w", err)
	}

	if !result.Success {
		return fmt.Errorf("registration rejected by gateway")
	}

	// Use top-level token if data.agentToken is empty
	agentToken := result.Data.Token
	if agentToken == "" {
		agentToken = result.Token
	}

	if result.Data.AgentID == "" || agentToken == "" {
		return fmt.Errorf("gateway returned empty agentId or token")
	}

	// Save mTLS certificates if provided
	if result.Data.ClientCert != "" && result.Data.ClientKey != "" && result.Data.CACert != "" {
		if err := cfg.SaveCertificates(
			result.Data.ClientCert,
			result.Data.ClientKey,
			result.Data.CACert,
		); err != nil {
			slog.Warn("Could not save mTLS certificates", "error", err)
		} else {
			slog.Info("mTLS certificates saved",
				"cert", cfg.ClientCertPath,
				"key", cfg.ClientKeyPath,
				"ca", cfg.CACertPath,
			)
		}
	}

	// Save command signing key
	if result.Data.CommandSigningKey != "" {
		cfg.CommandSigningKey = result.Data.CommandSigningKey
		slog.Info("Command signing key received and stored")
	}

	// Persist registration (JWT stored encrypted at rest)
	if err := cfg.SaveRegistration(result.Data.AgentID, agentToken); err != nil {
		slog.Warn("Could not persist registration to config file", "error", err)
	}

	slog.Info("Registration successful",
		"agentId", result.Data.AgentID,
		"mTLS", result.Data.ClientCert != "",
		"commandSigning", result.Data.CommandSigningKey != "",
	)

	return nil
}

// RefreshToken calls the rotate-token endpoint to get a fresh JWT.
// SECURITY: Uses current JWT in Authorization header.
func RefreshToken(cfg *config.Config) (string, error) {
	url := strings.TrimRight(cfg.GatewayURL, "/") + "/api/agent/rotate-token"

	req, err := http.NewRequest("POST", url, nil)
	if err != nil {
		return "", fmt.Errorf("create refresh request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+cfg.AgentToken)
	req.Header.Set("Content-Type", "application/json")

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("token refresh request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("token refresh failed (HTTP %d)", resp.StatusCode)
	}

	var result struct {
		Success bool   `json:"success"`
		Token   string `json:"token"`
	}
	body, _ := io.ReadAll(resp.Body)
	if err := json.Unmarshal(body, &result); err != nil {
		return "", fmt.Errorf("parse refresh response: %w", err)
	}

	if !result.Success || result.Token == "" {
		return "", fmt.Errorf("token refresh returned empty token")
	}

	return result.Token, nil
}

// proofContext starts the message signed to recover. The direct TLS listener uses
// the same key, and a TLS 1.2 client picks the first 32 bytes that are signed
// there. This is longer, so a handshake can never yield a valid proof.
const proofContext = "WarnHack agent re-registration proof v1"

// reRegisterRequest carries the proof. Gateways before 4.35 read only the first
// two fields.
type reRegisterRequest struct {
	AgentID         string `json:"agentId"`
	CertFingerprint string `json:"certFingerprint"`
	Certificate     string `json:"certificate,omitempty"`
	Challenge       string `json:"challenge,omitempty"`
	Signature       string `json:"signature,omitempty"`
}

// ReRegisterWithCert gets new credentials without a registration secret or a
// valid JWT, which the install-token flow leaves as the only way back.
//
// SECURITY: the agent proves its identity by signing a single-use challenge from
// the gateway with its certificate's private key. The fingerprint is public (local
// agents pin it) and proves nothing.
func ReRegisterWithCert(cfg *config.Config) error {
	if cfg.AgentID == "" {
		return fmt.Errorf("no agentId — agent was never registered")
	}

	reqBody, err := buildReRegisterRequest(cfg)
	if err != nil {
		return err
	}

	data, err := json.Marshal(reqBody)
	if err != nil {
		return fmt.Errorf("marshal re-registration request: %w", err)
	}

	url := strings.TrimRight(cfg.GatewayURL, "/") + "/api/agent/re-register"
	slog.Info("Cert-based re-registration", "url", url, "agentId", cfg.AgentID)

	req, err := http.NewRequest("POST", url, bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("create re-registration request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	client := buildMTLSClient(cfg)
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("re-registration request failed: %w", err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("re-registration failed (HTTP %d): %s", resp.StatusCode, string(body))
	}

	var result struct {
		Success bool                 `json:"success"`
		Token   string               `json:"token"`
		Data    RegistrationResponse `json:"data"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		return fmt.Errorf("parse re-registration response: %w", err)
	}

	if !result.Success {
		return fmt.Errorf("re-registration rejected by gateway")
	}

	agentToken := result.Data.Token
	if agentToken == "" {
		agentToken = result.Token
	}

	if agentToken == "" {
		return fmt.Errorf("gateway returned empty token")
	}

	// Only gateways before 4.35 replace the certificate here.
	if result.Data.ClientCert != "" && result.Data.ClientKey != "" && result.Data.CACert != "" {
		if err := cfg.SaveCertificates(
			result.Data.ClientCert,
			result.Data.ClientKey,
			result.Data.CACert,
		); err != nil {
			slog.Warn("Could not save new mTLS certificates", "error", err)
		} else {
			slog.Info("Fresh mTLS certificates saved after re-registration")
		}
	}

	// Save command signing key
	if result.Data.CommandSigningKey != "" {
		cfg.CommandSigningKey = result.Data.CommandSigningKey
	}

	// Persist new JWT
	if err := cfg.SaveRegistration(cfg.AgentID, agentToken); err != nil {
		slog.Warn("Could not persist re-registration to config", "error", err)
	}

	cfg.AgentToken = agentToken
	slog.Info("Cert-based re-registration successful", "agentId", cfg.AgentID)
	return nil
}

// buildReRegisterRequest fetches a challenge and signs it.
func buildReRegisterRequest(cfg *config.Config) (*reRegisterRequest, error) {
	certFingerprint, err := computeCertFingerprint(cfg.ClientCertPath)
	if err != nil {
		return nil, fmt.Errorf("cannot compute cert fingerprint: %w", err)
	}
	req := &reRegisterRequest{AgentID: cfg.AgentID, CertFingerprint: certFingerprint}

	challenge, err := fetchChallenge(cfg)
	if err != nil {
		return nil, err
	}
	if challenge == "" {
		slog.Warn("The gateway does not ask for a signed challenge yet, sending the fingerprint only")
		return req, nil
	}

	pair, err := tls.LoadX509KeyPair(cfg.ClientCertPath, cfg.ClientKeyPath)
	if err != nil {
		return nil, fmt.Errorf("load client certificate: %w", err)
	}
	signature, err := signChallenge(pair.PrivateKey, cfg.AgentID, challenge)
	if err != nil {
		return nil, err
	}
	req.Certificate = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[0]}))
	req.Challenge = challenge
	req.Signature = signature
	return req, nil
}

// fetchChallenge returns "" when the gateway is too old to have challenges.
func fetchChallenge(cfg *config.Config) (string, error) {
	body, _ := json.Marshal(map[string]string{"agentId": cfg.AgentID})
	url := strings.TrimRight(cfg.GatewayURL, "/") + "/api/agent/re-register/challenge"
	resp, err := buildMTLSClient(cfg).Post(url, "application/json", bytes.NewReader(body))
	if err != nil {
		return "", fmt.Errorf("re-registration challenge request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return "", nil
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("re-registration challenge failed (HTTP %d)", resp.StatusCode)
	}
	var result struct {
		Data struct {
			Challenge string `json:"challenge"`
		} `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&result); err != nil {
		return "", fmt.Errorf("parse re-registration challenge: %w", err)
	}
	if result.Data.Challenge == "" {
		return "", fmt.Errorf("gateway returned an empty re-registration challenge")
	}
	return result.Data.Challenge, nil
}

// signChallenge returns the base64 RSA-PSS SHA-256 signature the gateway checks.
func signChallenge(key crypto.PrivateKey, agentID, challenge string) (string, error) {
	rsaKey, ok := key.(*rsa.PrivateKey)
	if !ok {
		return "", fmt.Errorf("the client key is %T, expected RSA", key)
	}
	digest := sha256.Sum256([]byte(proofContext + "\n" + agentID + "\n" + challenge))
	signature, err := rsa.SignPSS(rand.Reader, rsaKey, crypto.SHA256, digest[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
	if err != nil {
		return "", fmt.Errorf("sign re-registration challenge: %w", err)
	}
	return base64.StdEncoding.EncodeToString(signature), nil
}

// computeCertFingerprint reads a PEM certificate file and returns its SHA-256 fingerprint
// as a hex string, matching the format used by the backend's caService.
func computeCertFingerprint(certPath string) (string, error) {
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return "", fmt.Errorf("read cert %s: %w", certPath, err)
	}

	// Decode PEM to DER
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return "", fmt.Errorf("no PEM block found in %s", certPath)
	}

	hash := sha256.Sum256(block.Bytes)
	return fmt.Sprintf("%x", hash[:]), nil
}

// buildMTLSClient creates an HTTP client configured with the agent's mTLS certificates.
func buildMTLSClient(cfg *config.Config) *http.Client {
	if !cfg.HasMTLS() {
		return &http.Client{Timeout: 15 * time.Second}
	}

	cert, err := tls.LoadX509KeyPair(cfg.ClientCertPath, cfg.ClientKeyPath)
	if err != nil {
		slog.Warn("Could not load mTLS certs for re-registration, using plain HTTPS", "error", err)
		return &http.Client{Timeout: 15 * time.Second}
	}

	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	}

	return &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: tlsCfg,
		},
	}
}

// buildRegistrationMetadata collects system info for merge matching.
// Includes SSH host key fingerprint and self-reported public IP so the backend
// can merge this agent with an existing SSH-only server record.
func buildRegistrationMetadata() map[string]interface{} {
	meta := map[string]interface{}{
		// Report the build-injected version so the fleet is visible, rather
		// than a hardcoded placeholder. `dev` means a non-release build.
		"version": updater.Version,
		"os":      detectOS(),
	}

	// Read SSH host key for merge matching
	if fp := readSSHHostKeyFingerprint(); fp != "" {
		meta["sshHostKeyFingerprint"] = fp
	}

	// Detect public IP for merge matching
	if ip := detectPublicIP(); ip != "" {
		meta["reportedIP"] = ip
	}

	return meta
}

// readSSHHostKeyFingerprint reads the server's SSH host public key and computes
// its SHA-256 fingerprint. Tries ed25519 first, then falls back to RSA and ECDSA.
// Returns empty string if no host key is readable (non-fatal).
func readSSHHostKeyFingerprint() string {
	keyPaths := []string{
		"/etc/ssh/ssh_host_ed25519_key.pub",
		"/etc/ssh/ssh_host_ecdsa_key.pub",
		"/etc/ssh/ssh_host_rsa_key.pub",
	}

	for _, path := range keyPaths {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}

		// SSH public key format: "type base64data comment\n"
		// We hash the raw key bytes (type + base64data) for the fingerprint
		parts := strings.Fields(strings.TrimSpace(string(data)))
		if len(parts) < 2 {
			continue
		}

		keyBytes, err := base64.StdEncoding.DecodeString(parts[1])
		if err != nil {
			continue
		}

		hash := sha256.Sum256(keyBytes)
		fingerprint := "SHA256:" + base64.RawStdEncoding.EncodeToString(hash[:])

		slog.Info("SSH host key fingerprint computed",
			"keyFile", path,
			"fingerprint", fingerprint[:20]+"...",
		)
		return fingerprint
	}

	slog.Debug("No SSH host key found for merge matching")
	return ""
}

// detectPublicIP returns the agent's public-facing IP address.
// Tries AWS IMDSv2 first, then falls back to ipify.
func detectPublicIP() string {
	// Try AWS EC2 metadata (IMDSv2)
	if ip := queryAWSMetadataIP(); ip != "" {
		return ip
	}

	// Try DigitalOcean metadata
	if ip := queryDOMetadataIP(); ip != "" {
		return ip
	}

	// Fallback: external IP service
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get("https://api.ipify.org")
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return ""
	}
	body, _ := io.ReadAll(resp.Body)
	ip := strings.TrimSpace(string(body))
	if net.ParseIP(ip) != nil {
		return ip
	}
	return ""
}

// queryAWSMetadataIP tries AWS EC2 IMDSv2 for the public IPv4.
func queryAWSMetadataIP() string {
	client := &http.Client{Timeout: 2 * time.Second}

	tokenReq, _ := http.NewRequest("PUT", "http://169.254.169.254/latest/api/token", nil)
	tokenReq.Header.Set("X-aws-ec2-metadata-token-ttl-seconds", "30")
	tokenResp, err := client.Do(tokenReq)
	if err != nil {
		return ""
	}
	defer tokenResp.Body.Close()
	token, _ := io.ReadAll(tokenResp.Body)
	if len(token) == 0 {
		return ""
	}

	ipReq, _ := http.NewRequest("GET", "http://169.254.169.254/latest/meta-data/public-ipv4", nil)
	ipReq.Header.Set("X-aws-ec2-metadata-token", string(token))
	ipResp, err := client.Do(ipReq)
	if err != nil {
		return ""
	}
	defer ipResp.Body.Close()
	if ipResp.StatusCode != 200 {
		return ""
	}
	body, _ := io.ReadAll(ipResp.Body)
	ip := strings.TrimSpace(string(body))
	if net.ParseIP(ip) != nil {
		return ip
	}
	return ""
}

// queryDOMetadataIP tries DigitalOcean droplet metadata for the public IPv4.
func queryDOMetadataIP() string {
	client := &http.Client{Timeout: 2 * time.Second}
	req, _ := http.NewRequest("GET", "http://169.254.169.254/metadata/v1/interfaces/public/0/ipv4/address", nil)
	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return ""
	}
	body, _ := io.ReadAll(resp.Body)
	ip := strings.TrimSpace(string(body))
	if net.ParseIP(ip) != nil {
		return ip
	}
	return ""
}

func detectOS() string {
	// Simple OS detection
	return "linux"
}
