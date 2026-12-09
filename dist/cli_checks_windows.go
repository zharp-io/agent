//go:build windows

package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
)

// Administrators and SYSTEM may change it, Users may read it; nothing inherited from
// ProgramData (where Users can create files). The agent runs as LocalSystem and refuses a
// checks.yaml anyone else can change. The folder passes the same rights on to what's made in it.
func checksACL(folder bool) []string {
	inherit := ""
	if folder {
		inherit = "(OI)(CI)"
	}
	return []string{"/inheritance:r", "/grant:r",
		"*S-1-5-32-544:" + inherit + "F",  // Administrators
		"*S-1-5-18:" + inherit + "F",      // SYSTEM
		"*S-1-5-32-545:" + inherit + "RX", // Users
	}
}

func writeChecksSample(path string) error {
	dir := filepath.Dir(path)
	if _, err := os.Stat(dir); errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
		if err := lockChecksACL(dir, true); err != nil {
			return err
		}
	}
	if err := createChecksFile(path, 0o644); err != nil {
		return err
	}
	if err := lockChecksACL(path, false); err != nil {
		os.Remove(path) //nolint:errcheck
		return err
	}
	return nil
}

func lockChecksACL(path string, folder bool) error {
	if out, err := exec.Command("icacls", path, "/setowner", "*S-1-5-32-544", "/Q").CombinedOutput(); err != nil {
		return fmt.Errorf("set owner: %v: %s", err, out)
	}
	args := append(append([]string{path}, checksACL(folder)...), "/Q")
	if out, err := exec.Command("icacls", args...).CombinedOutput(); err != nil {
		return fmt.Errorf("set permissions: %v: %s", err, out)
	}
	return nil
}
