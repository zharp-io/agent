//go:build !windows

package main

import (
	"errors"
	"os"
	"path/filepath"
)

// writeChecksSample: root-owned, 0644 in a root-owned 0755 folder, like actions.yaml (the agent
// refuses a checks.yaml anyone but root can change).
func writeChecksSample(path string) error {
	if os.Geteuid() != 0 {
		return errors.New("needs root")
	}
	dir := filepath.Dir(path)
	if _, err := os.Stat(dir); errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
		_ = os.Chown(dir, 0, 0)
		_ = os.Chmod(dir, 0o755)
	}
	if err := createChecksFile(path, 0o644); err != nil {
		return err
	}
	_ = os.Chown(path, 0, 0)
	return os.Chmod(path, 0o644)
}
