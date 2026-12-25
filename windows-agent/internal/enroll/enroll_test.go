package enroll

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// httptest, so these run with no backend. What matters most here is that the install
// token travels in a header and never in the URL, and that a rejected token is
// distinguishable from a transient failure — retrying a dead token forever is a support
// call, not a recovery.

func windowsPlatform() *Platform {
	return &Platform{
		OsFamily:     OsFamilyWindows,
		OsVersion:    "Windows Server 2022",
		OsBuild:      "20348",
		Arch:         "amd64",
		Capabilities: []string{CapabilityRDP, CapabilityMetrics, CapabilityFiles},
	}
}

func serve(t *testing.T, handler http.HandlerFunc) *Client {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)

	c, err := NewClient(srv.URL, 5*time.Second)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return c
}

func TestRegisterSendsTheTokenInAHeaderNotTheURL(t *testing.T) {
	var gotHeader, gotURL string
	c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		gotHeader = r.Header.Get("x-install-token")
		gotURL = r.URL.String()
		writeSuccess(w)
	})

	if _, err := c.Register(context.Background(), "tok-secret", Request{Hostname: "win-1"}); err != nil {
		t.Fatalf("Register: %v", err)
	}

	if gotHeader != "tok-secret" {
		t.Errorf("x-install-token = %q, want the token", gotHeader)
	}
	// A URL is logged by every proxy and access log in the path.
	if strings.Contains(gotURL, "tok-secret") {
		t.Errorf("the install token appeared in the URL: %s", gotURL)
	}
}

func TestRegisterSendsPlatformMetadata(t *testing.T) {
	var body map[string]any
	c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		json.Unmarshal(raw, &body)
		writeSuccess(w)
	})

	if _, err := c.Register(context.Background(), "tok", Request{
		Hostname: "win-1",
		Platform: windowsPlatform(),
	}); err != nil {
		t.Fatalf("Register: %v", err)
	}

	platform, ok := body["platform"].(map[string]any)
	if !ok {
		t.Fatalf("no platform object in the request body: %v", body)
	}
	if platform["osFamily"] != "windows" {
		t.Errorf("osFamily = %v, want windows", platform["osFamily"])
	}
	if platform["osBuild"] != "20348" {
		t.Errorf("osBuild = %v, want 20348", platform["osBuild"])
	}
	caps, _ := platform["capabilities"].([]any)
	if len(caps) != 3 {
		t.Errorf("capabilities = %v, want three entries", caps)
	}
}

func TestRegisterReturnsCredentials(t *testing.T) {
	c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
		io.WriteString(w, `{"success":true,"token":"envelope-token","data":{
			"agentId":"agent_abc","agentToken":"data-token","commandSigningKey":"key"}}`)
	})

	creds, err := c.Register(context.Background(), "tok", Request{Hostname: "win-1"})
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	if creds.AgentID != "agent_abc" {
		t.Errorf("AgentID = %q", creds.AgentID)
	}
	// The envelope token wins, matching the Linux agent.
	if creds.AgentToken != "envelope-token" {
		t.Errorf("AgentToken = %q, want the envelope token", creds.AgentToken)
	}
}

func TestRegisterFallsBackToTheDataToken(t *testing.T) {
	c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
		io.WriteString(w, `{"success":true,"data":{"agentId":"a","agentToken":"only-in-data"}}`)
	})

	creds, err := c.Register(context.Background(), "tok", Request{Hostname: "win-1"})
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	if creds.AgentToken != "only-in-data" {
		t.Errorf("AgentToken = %q", creds.AgentToken)
	}
}

// A rejected token needs a NEW token from the dashboard, so it must be distinguishable
// from a transient failure. Retrying a dead token with backoff forever looks like a
// broken agent.
func TestRejectedTokenIsDistinguishable(t *testing.T) {
	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		c := serve(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(status)
			io.WriteString(w, `{"success":false,"error":"Invalid or expired install token."}`)
		})

		_, err := c.Register(context.Background(), "stale", Request{Hostname: "win-1"})
		if !errors.Is(err, ErrTokenRejected) {
			t.Errorf("status %d gave err = %v, want ErrTokenRejected", status, err)
		}
		if errors.Is(err, ErrTransient) {
			t.Errorf("status %d was classified transient; it will never succeed on retry", status)
		}
	}
}

func TestRateLimitIsRetryableAndNamed(t *testing.T) {
	c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
	})

	_, err := c.Register(context.Background(), "tok", Request{Hostname: "win-1"})
	if !errors.Is(err, ErrRateLimited) {
		t.Errorf("err = %v, want ErrRateLimited", err)
	}
}

func TestServerErrorsAreTransient(t *testing.T) {
	for _, status := range []int{500, 502, 503} {
		c := serve(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(status)
		})
		_, err := c.Register(context.Background(), "tok", Request{Hostname: "win-1"})
		if !errors.Is(err, ErrTransient) {
			t.Errorf("status %d gave err = %v, want ErrTransient", status, err)
		}
	}
}

// A 4xx that is not an auth failure means the request itself is wrong; retrying it
// unchanged forever is worse than stopping.
func TestClientErrorIsNotTransient(t *testing.T) {
	c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		io.WriteString(w, `{"success":false,"error":"hostname required"}`)
	})

	_, err := c.Register(context.Background(), "tok", Request{Hostname: "win-1"})
	if err == nil {
		t.Fatal("a 400 was accepted")
	}
	if errors.Is(err, ErrTransient) {
		t.Error("a 400 was classified transient; the agent would retry an unchanged bad request forever")
	}
}

// A response that claims success but omits the identity is unusable — accepting it
// leaves the agent looping on a connection it can never authenticate.
func TestSuccessWithoutIdentityIsRejected(t *testing.T) {
	for _, body := range []string{
		`{"success":true,"data":{"agentToken":"t"}}`,
		`{"success":true,"data":{"agentId":"a"}}`,
		`{"success":true,"data":{}}`,
		`{"success":true}`,
	} {
		c := serve(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusCreated)
			io.WriteString(w, body)
		})
		if _, err := c.Register(context.Background(), "tok", Request{Hostname: "win-1"}); err == nil {
			t.Errorf("accepted an identity-less success: %s", body)
		}
	}
}

func TestUndecodableResponseIsTransient(t *testing.T) {
	c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
		io.WriteString(w, "<html>gateway error</html>")
	})

	_, err := c.Register(context.Background(), "tok", Request{Hostname: "win-1"})
	if !errors.Is(err, ErrTransient) {
		t.Errorf("err = %v, want ErrTransient", err)
	}
}

func TestMissingTokenIsRefusedLocally(t *testing.T) {
	c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		t.Error("a request was sent with no install token")
	})

	if _, err := c.Register(context.Background(), "", Request{Hostname: "win-1"}); !errors.Is(err, ErrTokenRejected) {
		t.Errorf("err = %v, want ErrTokenRejected", err)
	}
}

func TestInvalidPlatformIsRefusedBeforeSending(t *testing.T) {
	sent := false
	c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		sent = true
		writeSuccess(w)
	})

	bad := windowsPlatform()
	bad.Capabilities = []string{"rdp", "telepathy"}

	if _, err := c.Register(context.Background(), "tok", Request{Hostname: "w", Platform: bad}); err == nil {
		t.Fatal("an unknown capability was accepted")
	}
	if sent {
		// Local refusal names the field; a backend rejection is harder to diagnose from
		// the agent side.
		t.Error("the request was sent despite invalid platform metadata")
	}
}

func TestPlatformValidate(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(*Platform)
		wantErr bool
	}{
		{"valid", func(*Platform) {}, false},
		{"bad osFamily", func(p *Platform) { p.OsFamily = "darwin" }, true},
		{"empty osVersion", func(p *Platform) { p.OsVersion = "" }, true},
		{"bad arch", func(p *Platform) { p.Arch = "riscv" }, true},
		{"unknown capability", func(p *Platform) { p.Capabilities = []string{"video"} }, true},
		{"no capabilities is allowed", func(p *Platform) { p.Capabilities = nil }, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := windowsPlatform()
			tc.mutate(p)
			err := p.Validate()
			if tc.wantErr != (err != nil) {
				t.Errorf("Validate() = %v, wantErr %t", err, tc.wantErr)
			}
		})
	}
}

// The capability is reported, never inferred from the OS. A Windows host with no
// capturable display surface cannot serve a desktop session, and claiming otherwise makes
// the control plane offer sessions that always fail.
func TestHasRDPReflectsWhatWasReportedNotTheOS(t *testing.T) {
	windowsWithout := &Platform{
		OsFamily: OsFamilyWindows, OsVersion: "Windows Server 2022", Arch: "amd64",
		Capabilities: []string{CapabilityMetrics},
	}
	if windowsWithout.HasRDP() {
		t.Error("HasRDP() true for a Windows host that reported no rdp capability")
	}
	if !windowsPlatform().HasRDP() {
		t.Error("HasRDP() false for a platform that reported rdp")
	}
}

func TestNewClientValidates(t *testing.T) {
	if _, err := NewClient("", time.Second); err == nil {
		t.Error("accepted an empty gateway URL")
	}
	// A zero timeout must not mean "wait forever" on a host we do not control.
	c, err := NewClient("https://example.com", 0)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if c.http.Timeout == 0 {
		t.Error("timeout was left at zero, which blocks indefinitely")
	}
}

func TestNewClientTrimsTrailingSlash(t *testing.T) {
	var path string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path = r.URL.Path
		writeSuccess(w)
	}))
	defer srv.Close()

	c, _ := NewClient(srv.URL+"/", 5*time.Second)
	c.Register(context.Background(), "tok", Request{Hostname: "w"})

	// A doubled slash would 404 on a strict router.
	if path != "/api/agent/register" {
		t.Errorf("path = %q, want /api/agent/register", path)
	}
}

func TestContextCancellationIsRespected(t *testing.T) {
	c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(2 * time.Second)
		writeSuccess(w)
	})

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	if _, err := c.Register(ctx, "tok", Request{Hostname: "w"}); err == nil {
		t.Fatal("Register ignored a cancelled context")
	}
}

func writeSuccess(w http.ResponseWriter) {
	w.WriteHeader(http.StatusCreated)
	io.WriteString(w, `{"success":true,"token":"t","data":{"agentId":"agent_1","agentToken":"t"}}`)
}

func TestRotateToken(t *testing.T) {
	status, body := http.StatusOK, `{"success":true,"token":"new"}`
	c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.String() != "/api/agent/rotate-token" || r.Header.Get("Authorization") != "Bearer old" {
			t.Errorf("%s %s, Authorization %q", r.Method, r.URL, r.Header.Get("Authorization"))
		}
		w.WriteHeader(status)
		io.WriteString(w, body)
	})
	if token, err := c.RotateToken(context.Background(), "old"); err != nil || token != "new" {
		t.Errorf("token = %q, err = %v", token, err)
	}
	// Only a 401 speaks about the credentials. A proxy's 403 or 502 does not.
	for _, tc := range []struct {
		status int
		body   string
		want   error
	}{
		{http.StatusUnauthorized, `{"success":false}`, ErrAgentTokenRejected},
		{http.StatusForbidden, "<html>", ErrTransient},
		{http.StatusTooManyRequests, "", ErrTransient},
		{http.StatusBadGateway, "<html>", ErrTransient},
		{http.StatusOK, "<html>", ErrTransient},
		{http.StatusOK, `{"success":true}`, ErrTransient},
	} {
		status, body = tc.status, tc.body
		if token, err := c.RotateToken(context.Background(), "old"); !errors.Is(err, tc.want) || token != "" {
			t.Errorf("%d %q: token = %q, err = %v, want %v", tc.status, tc.body, token, err, tc.want)
		}
	}
}
