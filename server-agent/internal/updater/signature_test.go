package updater

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/server-agent/internal/relsig"
)

// published is what the server hands out. Nil files are not found.
type published struct {
	announced             string
	list, signature, body []byte
	requests              []string
}

// publish signs a release with a throwaway key that the updater trusts during
// the test. sum replaces the real checksum of body.
func publish(t *testing.T, version, body, sum string) *published {
	t.Helper()
	public, secret, err := relsig.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if sum == "" {
		sum = fmt.Sprintf("%x", sha256.Sum256([]byte(body)))
	}
	p := &published{announced: version, body: []byte(body)}
	p.list = fmt.Appendf(nil, "# warnhack-agents %s\n%064d  other\n%s  %s\n", version, 0, sum, binaryName())
	if p.signature, err = relsig.Sign(p.list, secret); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.requests = append(p.requests, r.URL.Path)
		answer := map[string][]byte{
			"/version":               fmt.Appendf(nil, `{"version":%q}`, p.announced),
			"/checksums.txt":         p.list,
			"/checksums.txt.minisig": p.signature,
			"/" + binaryName():       p.body,
		}[r.URL.Path]
		if answer == nil {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(answer)
	}))
	oldURL, oldKeys := downloadURL, releaseKeys
	downloadURL, releaseKeys = srv.URL, []string{public}
	t.Cleanup(func() { srv.Close(); downloadURL, releaseKeys = oldURL, oldKeys })
	return p
}

// agent is an installed agent of version 1.0.0. It returns its path.
func agent(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "agent")
	if err := os.WriteFile(path, []byte(script("1.0.0")), 0755); err != nil {
		t.Fatal(err)
	}
	oldVersion, oldExec, oldRestart, oldMarker := Version, currentExecutable, restart, lastUpdateFile
	Version = "1.0.0"
	currentExecutable = func() (string, error) { return path, nil }
	restart = func() {}
	lastUpdateFile = filepath.Join(t.TempDir(), "marker")
	t.Cleanup(func() {
		Version, currentExecutable, restart, lastUpdateFile = oldVersion, oldExec, oldRestart, oldMarker
	})
	return path
}

func TestOnlySignedReleasesAreInstalled(t *testing.T) {
	_, otherSecret, _ := relsig.GenerateKey()
	for name, change := range map[string]func(p *published){
		"no signature":     func(p *published) { p.signature = nil },
		"no list":          func(p *published) { p.list = nil },
		"signed by others": func(p *published) { p.signature, _ = relsig.Sign(p.list, otherSecret) },
		"list changed":     func(p *published) { p.list = append(p.list, "# more\n"...) },
		"old one as new":   func(p *published) { p.announced = "3.0.0" },
		"no key built in":  func(*published) { releaseKeys = nil },
		"own program with its own list": func(p *published) {
			p.body = []byte(script("2.0.0") + "# not from us\n")
			p.list = fmt.Appendf(nil, "# warnhack-agents 2.0.0\n%x  %s\n", sha256.Sum256(p.body), binaryName())
		},
	} {
		t.Run(name, func(t *testing.T) {
			path := agent(t)
			p := publish(t, "2.0.0", script("2.0.0"), "")
			change(p)

			if release, err := available(""); err == nil || release.Version != "" {
				t.Errorf("offered as an update: %q, %v", release.Version, err)
			}
			if err := apply(versionInfo{Version: p.announced}, true, Host{}); err == nil {
				t.Error("installed by itself")
			}
			if _, _, err := Install(""); err == nil {
				t.Error("installed by hand")
			}
			if b, _ := os.ReadFile(path); string(b) != script("1.0.0") {
				t.Error("the program was changed")
			}
			for _, r := range p.requests {
				if r == "/"+binaryName() {
					t.Error("downloaded before the signature was checked")
				}
			}
		})
	}
}

func TestOlderReleasesAreNotOffered(t *testing.T) {
	for _, version := range []string{"0.9.0", "1.0.0"} {
		path := agent(t)
		publish(t, version, script(version), "")
		if version, _, err := Install(""); err != nil || version != "" {
			t.Errorf("Install: %q, %v", version, err)
		}
		if b, _ := os.ReadFile(path); string(b) != script("1.0.0") {
			t.Error("the program was changed")
		}
	}
}

func TestInstallByHand(t *testing.T) {
	path := agent(t)
	publish(t, "2.0.0", script("2.0.0"), "")
	version, where, err := Install("")
	if err != nil || version != "2.0.0" || where != path {
		t.Fatalf("%q, %q, %v", version, where, err)
	}
	if b, _ := os.ReadFile(path); string(b) != script("2.0.0") {
		t.Error("not installed")
	}

	Version = "dev"
	if _, _, err := Install(""); err == nil {
		t.Error("replaced somebody's own build")
	}
}

// With automatic updates off, nothing is installed for however long, and not an
// urgent release either.
func TestAutomaticUpdatesOff(t *testing.T) {
	now, checks := time.Unix(1_800_000_000, 0), 0
	latest, failure := versionInfo{Version: "2.0.0", Urgent: true}, error(nil)
	s := scheduler{
		interval: time.Hour,
		busy:     func() bool { return false },
		warn:     func(string) { t.Error("terminals were warned") },
		now:      func() time.Time { return now },
		check:    announce(func() (versionInfo, error) { checks++; return latest, failure }),
		apply:    func(versionInfo, bool) error { t.Error("installed"); return nil },
	}
	for i := range 72 {
		if i == 40 {
			failure = errors.New("offline")
		}
		now = now.Add(s.step())
	}
	if checks != 72 {
		t.Errorf("%d checks in 72 hours", checks)
	}
}
