package auth

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/server-agent/internal/config"
)

func registeredAgent(t *testing.T, gateway string) *config.Config {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "agent_1"}, NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	cfg := config.DefaultConfig()
	cfg.GatewayURL, cfg.AgentID, cfg.AgentToken = gateway, "agent_1", "expired"
	cfg.ConfigPath = filepath.Join(dir, "agent.conf")
	cfg.ClientCertPath, cfg.ClientKeyPath, cfg.CACertPath = filepath.Join(dir, "c.pem"), filepath.Join(dir, "k.pem"), filepath.Join(dir, "ca.pem")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	if err := cfg.SaveCertificates(string(certPEM), string(keyPEM), string(certPEM)); err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestReRegisterSignsTheChallenge(t *testing.T) {
	var got reRegisterRequest
	mux := http.NewServeMux()
	mux.HandleFunc("/api/agent/re-register/challenge", func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte(`{"success":true,"data":{"challenge":"c-1","expiresIn":60}}`))
	})
	mux.HandleFunc("/api/agent/re-register", func(w http.ResponseWriter, r *http.Request) {
		json.NewDecoder(r.Body).Decode(&got)
		w.Write([]byte(`{"success":true,"token":"new","data":{"agentId":"agent_1","agentToken":"new","commandSigningKey":"k"}}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	cfg := registeredAgent(t, srv.URL)
	certBefore, _ := os.ReadFile(cfg.ClientCertPath)

	if err := ReRegisterWithCert(cfg); err != nil {
		t.Fatal(err)
	}

	block, _ := pem.Decode([]byte(got.Certificate))
	if block == nil {
		t.Fatalf("no certificate sent: %+v", got)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := base64.StdEncoding.DecodeString(got.Signature)
	if err != nil {
		t.Fatal(err)
	}
	// Written out: this is the wire format, checked the same way by the backend.
	digest := sha256.Sum256([]byte("WarnHack agent re-registration proof v1\nagent_1\nc-1"))
	if err := rsa.VerifyPSS(cert.PublicKey.(*rsa.PublicKey), crypto.SHA256, digest[:], signature, &rsa.PSSOptions{SaltLength: 32}); err != nil {
		t.Errorf("signature: %v", err)
	}
	if got.AgentID != "agent_1" || got.Challenge != "c-1" {
		t.Errorf("request = %+v", got)
	}
	if cfg.AgentToken != "new" || cfg.CommandSigningKey != "k" {
		t.Error("new credentials not stored")
	}
	if certAfter, _ := os.ReadFile(cfg.ClientCertPath); string(certAfter) != string(certBefore) {
		t.Error("the certificate changed although the gateway sent none")
	}
	if len(proofContext) <= 32 {
		t.Error("proofContext must be longer than a TLS client random")
	}
}

func TestReRegisterOnOldGatewaySendsTheFingerprint(t *testing.T) {
	var got reRegisterRequest
	mux := http.NewServeMux()
	mux.HandleFunc("/api/agent/re-register", func(w http.ResponseWriter, r *http.Request) {
		json.NewDecoder(r.Body).Decode(&got)
		w.Write([]byte(`{"success":true,"token":"new"}`))
	})
	mux.HandleFunc("/", http.NotFound)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	cfg := registeredAgent(t, srv.URL)
	if err := ReRegisterWithCert(cfg); err != nil {
		t.Fatal(err)
	}
	if len(got.CertFingerprint) != 64 || got.Signature != "" {
		t.Errorf("request = %+v", got)
	}
}

// Anything but "no such endpoint" must not weaken the request.
func TestReRegisterDoesNotFallBackOnErrors(t *testing.T) {
	asked := false
	mux := http.NewServeMux()
	mux.HandleFunc("/api/agent/re-register/challenge", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTooManyRequests) })
	mux.HandleFunc("/api/agent/re-register", func(http.ResponseWriter, *http.Request) { asked = true })
	srv := httptest.NewServer(mux)
	defer srv.Close()

	if err := ReRegisterWithCert(registeredAgent(t, srv.URL)); err == nil || asked {
		t.Errorf("err = %v, asked without a proof = %v", err, asked)
	}
}
