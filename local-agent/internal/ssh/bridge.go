// Package ssh establishes SSH connections to target servers and
// bridges data between the WebSocket and SSH channel.
package ssh

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/local-agent/internal/auth"
	gossh "golang.org/x/crypto/ssh"
)

// Bridge manages an SSH connection and pipes data bidirectionally.
type Bridge struct {
	client  *gossh.Client
	session *gossh.Session
	stdin   io.WriteCloser
	writeMu sync.Mutex // keeps input in order; not needed to close
	closing sync.Once
	done    chan struct{} // closed by Close
}

const (
	keepaliveInterval = 30 * time.Second
	// keepaliveWait is how long the server may take to answer before the
	// connection counts as dead, as it is after a laptop slept or changed networks.
	keepaliveWait = 30 * time.Second
)

// DataCallback is called when SSH produces output.
type DataCallback func(data []byte)

// Connect establishes an SSH connection to the target server.
// The server's host key must match hostKeyFingerprint; see buildHostKeyCallback
// for an empty one.
// onClose is called once; shellExited tells the end of the shell from a lost connection.
func Connect(cfg *auth.SSHConfig, hostKeyFingerprint string, onData DataCallback, onClose func(shellExited bool)) (*Bridge, error) {
	// Build auth methods based on available credentials
	var authMethods []gossh.AuthMethod
	if cfg.PrivateKey != "" {
		signer, err := gossh.ParsePrivateKey([]byte(cfg.PrivateKey))
		if err != nil {
			return nil, fmt.Errorf("parse private key: %w", err)
		}
		authMethods = append(authMethods, gossh.PublicKeys(signer))
	}
	if cfg.Password != "" {
		authMethods = append(authMethods, gossh.Password(cfg.Password))
	}
	if len(authMethods) == 0 {
		return nil, fmt.Errorf("no SSH credentials provided (need privateKey or password)")
	}

	hostKeyCallback, err := buildHostKeyCallback(hostKeyFingerprint)
	if err != nil {
		return nil, err
	}

	sshConfig := &gossh.ClientConfig{
		User:            cfg.Username,
		Auth:            authMethods,
		HostKeyCallback: hostKeyCallback,
		Timeout:         10 * time.Second,
		// CRITICAL: Match ssh2 (Node.js) host key algorithm preference order.
		// Cloud mode uses ssh2 which prefers ed25519 > ecdsa > rsa. Go's default
		// prefers ecdsa > ed25519, causing a different host key to be negotiated
		// and a different fingerprint. Both modes MUST negotiate the same
		// key type so the stored fingerprint works for both.
		HostKeyAlgorithms: []string{
			"ssh-ed25519",
			"ecdsa-sha2-nistp256",
			"ecdsa-sha2-nistp384",
			"ecdsa-sha2-nistp521",
			"rsa-sha2-512",
			"rsa-sha2-256",
			"ssh-rsa",
		},
	}

	addr := net.JoinHostPort(cfg.Host, fmt.Sprintf("%d", cfg.Port))
	slog.Info("Connecting to SSH", "addr", addr, "user", cfg.Username)

	// PERFORMANCE: Dial TCP manually so we can set NoDelay before SSH handshake
	tcpConn, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		return nil, fmt.Errorf("tcp dial %s: %w", addr, err)
	}
	if tc, ok := tcpConn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		// KEEPALIVE: Prevent NAT/firewall from killing idle SSH connections
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(30 * time.Second)
	}

	// SSH handshake over the existing TCP connection. ClientConfig.Timeout only
	// covers dialing, which has happened already.
	_ = tcpConn.SetDeadline(time.Now().Add(20 * time.Second))
	sshConn, chans, reqs, err := gossh.NewClientConn(tcpConn, addr, sshConfig)
	if err != nil {
		tcpConn.Close()
		return nil, fmt.Errorf("ssh handshake %s: %w", addr, err)
	}
	_ = tcpConn.SetDeadline(time.Time{})
	client := gossh.NewClient(sshConn, chans, reqs)

	// SSH-level keepalive — sends "keepalive@openssh.com" requests every 30s.
	// This is application-layer keepalive on top of TCP keepalive.
	// Prevents SSH servers with ClientAliveInterval from killing idle sessions.
	keepaliveDone := make(chan struct{})
	go func() {
		ticker := time.NewTicker(keepaliveInterval)
		defer ticker.Stop()
		for {
			select {
			case <-keepaliveDone:
				return
			case <-ticker.C:
				// Without an answer SendRequest waits for good.
				overdue := time.AfterFunc(keepaliveWait, func() {
					slog.Warn("SSH server does not answer, closing the connection")
					client.Close()
				})
				_, _, err := client.SendRequest("keepalive@openssh.com", true, nil)
				overdue.Stop()
				if err != nil {
					slog.Debug("SSH keepalive failed, connection likely closed", "error", err)
					client.Close()
					return
				}
			}
		}
	}()

	session, err := client.NewSession()
	if err != nil {
		client.Close()
		return nil, fmt.Errorf("new session: %w", err)
	}

	// Request PTY
	cols := cfg.Cols
	if cols == 0 {
		cols = 80
	}
	rows := cfg.Rows
	if rows == 0 {
		rows = 24
	}

	modes := gossh.TerminalModes{
		gossh.ECHO:          1,
		gossh.TTY_OP_ISPEED: 115200,
		gossh.TTY_OP_OSPEED: 115200,
	}

	if err := session.RequestPty("xterm-256color", rows, cols, modes); err != nil {
		session.Close()
		client.Close()
		return nil, fmt.Errorf("request pty: %w", err)
	}

	stdin, err := session.StdinPipe()
	if err != nil {
		session.Close()
		client.Close()
		return nil, fmt.Errorf("stdin pipe: %w", err)
	}

	stdout, err := session.StdoutPipe()
	if err != nil {
		session.Close()
		client.Close()
		return nil, fmt.Errorf("stdout pipe: %w", err)
	}

	stderr, err := session.StderrPipe()
	if err != nil {
		session.Close()
		client.Close()
		return nil, fmt.Errorf("stderr pipe: %w", err)
	}

	if err := session.Shell(); err != nil {
		session.Close()
		client.Close()
		return nil, fmt.Errorf("start shell: %w", err)
	}

	bridge := &Bridge{
		client:  client,
		session: session,
		stdin:   stdin,
		done:    keepaliveDone,
	}

	// Read stdout — 32KB buffer for throughput on fast output (matches server agent)
	outputRead := make(chan struct{})
	go func() {
		defer close(outputRead)
		buf := make([]byte, 32768)
		for {
			n, err := stdout.Read(buf)
			if n > 0 {
				data := make([]byte, n)
				copy(data, buf[:n])
				onData(data)
			}
			if err != nil {
				return
			}
		}
	}()

	// Read stderr — 8KB buffer
	go func() {
		buf := make([]byte, 8192)
		for {
			n, err := stderr.Read(buf)
			if n > 0 {
				data := make([]byte, n)
				copy(data, buf[:n])
				onData(data)
			}
			if err != nil {
				break
			}
		}
	}()

	// Wait for session end
	ended := make(chan error, 1)
	go func() { ended <- session.Wait() }()
	go func() {
		var err error
		select {
		case err = <-ended:
			// The last output may still be on its way to the browser.
			select {
			case <-outputRead:
			case <-time.After(2 * time.Second):
			}
		case <-outputRead:
			select {
			case err = <-ended:
			case <-time.After(2 * time.Second):
				err = errors.New("no exit status")
			}
		}
		var exit *gossh.ExitError
		bridge.Close()
		onClose(err == nil || errors.As(err, &exit))
	}()

	slog.Info("SSH connected", "addr", addr)
	return bridge, nil
}

// Client returns the underlying SSH client for SFTP file operations.
func (b *Bridge) Client() *gossh.Client {
	return b.client
}

// Write sends data to SSH stdin (keyboard input from browser). It waits while
// the remote program does not read; Close ends that wait.
func (b *Bridge) Write(data []byte) error {
	b.writeMu.Lock()
	defer b.writeMu.Unlock()
	_, err := b.stdin.Write(data)
	return err
}

// Resize changes the SSH terminal dimensions.
func (b *Bridge) Resize(cols, rows int) error {
	return b.session.WindowChange(rows, cols)
}

// Close tears down the SSH bridge.
func (b *Bridge) Close() {
	b.closing.Do(func() {
		close(b.done)
		b.client.Close() // first: closing the session writes to the connection
		b.session.Close()
		slog.Info("SSH bridge closed")
	})
}

// errNoFingerprint marks a fingerprint that cannot be compared with anything.
var errNoFingerprint = errors.New("the SSH host key fingerprint from WarnHack is not valid, so the server cannot be checked")

// buildHostKeyCallback returns a check of the server's host key.
//
// SECURITY: without a fingerprint nothing is checked, and nothing is remembered
// for the next time either: somebody between this computer and the server could
// take its place and read the password. A fingerprint that is there but not
// readable is an error, never a reason to skip the check.
func buildHostKeyCallback(fingerprint string) (gossh.HostKeyCallback, error) {
	if fingerprint == "" {
		slog.Warn("Connecting without a check of the SSH host key: WarnHack has no fingerprint for this server yet")
		return gossh.InsecureIgnoreHostKey(), nil
	}
	want, err := parseFingerprint(fingerprint)
	if err != nil {
		return nil, err
	}
	slog.Info("Host key verification enabled", "fingerprint", fingerprint)
	return func(hostname string, remote net.Addr, key gossh.PublicKey) error {
		if digest := sha256.Sum256(key.Marshal()); digest != want {
			return fmt.Errorf("SSH host key mismatch — connection rejected (expected %x, got %x)", want, digest)
		}
		return nil
	}, nil
}

// parseFingerprint reads a SHA-256 digest in hex, or as OpenSSH writes it.
func parseFingerprint(fp string) (digest [sha256.Size]byte, err error) {
	var raw []byte
	if b64, ok := strings.CutPrefix(fp, "SHA256:"); ok {
		raw, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(b64, "="))
	} else {
		raw, err = hex.DecodeString(fp)
	}
	if err != nil || len(raw) != len(digest) {
		return digest, errNoFingerprint
	}
	return [sha256.Size]byte(raw), nil
}
