//go:build !windows

package zharpexporter

import (
	"fmt"
	"os"
	"syscall"
)

// checkChecksFileTrusted: checks.yaml must be owned by root and writable by nobody else, the same
// rule as actions.yaml (the agent runs what it lists).
func checkChecksFileTrusted(path string) error {
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != 0 {
		return fmt.Errorf("%s must be owned by root (sudo chown root:root %s)", path, path)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s must not be writable by group or others (sudo chmod 644 %s)", path, path)
	}
	return nil
}
