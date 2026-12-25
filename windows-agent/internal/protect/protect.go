// Package protect keeps other people who use this PC out of the agent's folder.
//
// Folders under C:\ProgramData let every local user read files and add new ones. This one
// holds the agent's credentials and a program that runs as SYSTEM, so only SYSTEM and
// Administrators may use it. The one exception is running the program: the tray and the
// capture helper run as the signed-in user.
package protect

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Security descriptors: owned by Administrators (BA), nothing inherited (P), full access for
// SYSTEM (SY) and Administrators. readExec is "read and execute" for Users (BU); on a folder
// it does not extend to the files in it.
const (
	fileSDDL = "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)"
	dirSDDL  = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
	readExec = "(A;;0x1200a9;;;BU)"
)

// folder protects dir, the folder above it, and everything in dir. exe is the agent program.
//
// It goes on after an error, because half a protection is better than none, and returns all of
// them. Nothing here may stop the agent: without it nobody could reach the PC to fix it.
func folder(dir, exe string, apply func(path, sddl string) error) error {
	var errs []error
	// From the outside in, so that nobody can swap a folder that is being worked on.
	for _, d := range []string{filepath.Dir(dir), dir} {
		info, err := os.Lstat(d)
		if err != nil {
			return errors.Join(append(errs, err)...)
		}
		if info.Mode().Type() != fs.ModeDir {
			// Following a link would change the permissions of some other folder.
			return errors.Join(append(errs, fmt.Errorf("%s is a link, not a folder", d))...)
		}
		if d == dir {
			errs = append(errs, removeLinks(dir)...)
		}
		if err := apply(d, dirSDDL+readExec); err != nil {
			errs = append(errs, err)
		}
	}

	err := filepath.WalkDir(dir, func(path string, e fs.DirEntry, err error) error {
		switch {
		case err != nil:
			errs = append(errs, err)
			return nil
		case path == dir:
			return nil
		case e.IsDir():
			err = apply(path, dirSDDL)
		case !e.Type().IsRegular():
			err = fmt.Errorf("%s is a link and was left alone", path)
		case strings.EqualFold(path, exe):
			err = apply(path, fileSDDL+readExec)
		case strings.EqualFold(filepath.Ext(path), ".dll"):
			// The agent ships none, and Windows may load one from here into the SYSTEM
			// process. Renamed rather than deleted, so that somebody can look at it.
			errs = append(errs, fmt.Errorf("%s does not belong to the agent, renamed to .blocked", path))
			if err = os.Rename(path, path+".blocked"); err == nil {
				err = apply(path+".blocked", fileSDDL)
			}
		default:
			err = apply(path, fileSDDL)
		}
		if err != nil {
			errs = append(errs, err)
		}
		return nil
	})
	return errors.Join(append(errs, err)...)
}

// removeLinks deletes links and junctions in dir, never what they point to. The agent creates
// none, and permissions set on dir could reach through them into another folder.
func removeLinks(dir string) (errs []error) {
	_ = filepath.WalkDir(dir, func(path string, e fs.DirEntry, err error) error {
		if err == nil && !e.IsDir() && !e.Type().IsRegular() {
			errs = append(errs, fmt.Errorf("removed a link that does not belong to the agent: %s", path))
			if err := os.Remove(path); err != nil {
				errs = append(errs, err)
			}
		}
		return nil
	})
	return errs
}
