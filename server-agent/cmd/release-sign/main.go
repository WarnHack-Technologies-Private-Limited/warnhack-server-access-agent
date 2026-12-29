// release-sign signs the list of checksums of a release. The agents install an
// update only if this was done with a key they know (internal/relsig).
//
//	release-sign keygen <file>     # new key: secret half into the file, public half on the screen
//	release-sign sign <folder>     # signs checksums.txt in the folder, with the secret key in AGENT_SIGNING_KEY
package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/server-agent/internal/relsig"
)

func main() {
	if len(os.Args) != 3 {
		fail(errors.New("usage: release-sign keygen <new file> | release-sign sign <folder>"))
	}
	switch command, path := os.Args[1], os.Args[2]; command {
	case "keygen":
		fail(keygen(path))
	case "sign":
		fail(sign(path, os.Getenv("AGENT_SIGNING_KEY"), relsig.Keys))
	default:
		fail(fmt.Errorf("unknown command %q", command))
	}
}

func fail(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "release-sign:", err)
		os.Exit(1)
	}
}

func keygen(path string) error {
	public, secret, err := relsig.GenerateKey()
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(secret); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "The secret key is in %s. It has no password: whoever has this file can sign updates.\nPublic key:\n", path)
	fmt.Println(public)
	return nil
}

// sign refuses whatever the agents would refuse later: a release nobody can
// install is found here, and not by thousands of agents.
func sign(dir, secret string, keys []string) error {
	if secret == "" {
		return errors.New("AGENT_SIGNING_KEY is not set, so this release cannot be signed. The agents would not install it")
	}
	list, err := os.ReadFile(filepath.Join(dir, relsig.ListName))
	if err != nil {
		return err
	}
	signature, err := relsig.Sign(list, secret)
	if err != nil {
		return err
	}
	release, err := relsig.Verify(list, signature, keys)
	if err != nil {
		return fmt.Errorf("the agents would refuse this signature: %w", err)
	}

	path := filepath.Join(dir, relsig.SignatureName)
	if err := os.WriteFile(path, signature, 0644); err != nil {
		return err
	}
	if err := complete(dir, release, keys); err != nil {
		os.Remove(path)
		return err
	}
	fmt.Printf("Signed %s with %d programs\n", release.Version, len(release.Files))
	return nil
}

// complete compares the list with the programs in the folder, both ways.
func complete(dir string, release relsig.Release, keys []string) error {
	programs, err := filepath.Glob(filepath.Join(dir, "warnhack-*"))
	if err != nil {
		return err
	}
	for _, path := range programs {
		if _, err := relsig.VerifyFile(path, keys); err != nil {
			return err
		}
	}
	if len(programs) != len(release.Files) || len(programs) == 0 {
		return fmt.Errorf("the list has %d programs, the folder %s has %d",
			len(release.Files), strings.TrimSuffix(dir, "/"), len(programs))
	}
	return nil
}
