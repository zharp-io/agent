//go:build !linux && !windows

package zharpexporter

import (
	"errors"
	"os/exec"
	"os/user"
)

// Actions run on Linux and Windows; root actions never run elsewhere.
func checkRootOwned(string) error { return errors.New("actions run on Linux and Windows servers only") }

// checkActionsFileTrusted: actions don't run here, so there's nothing to trust.
func checkActionsFileTrusted(string) error { return nil }

// runGroup: elsewhere the default (kill the process) applies.
func runGroup(cmd *exec.Cmd) error { return cmd.Run() }

// runAsUser: switching users is Linux only here.
func runAsUser(*exec.Cmd, *user.User) error {
	return errors.New("actions run on Linux and Windows servers only")
}
