//go:build !linux && !windows && !darwin

package zharpexporter

import (
	"errors"
	"os/exec"
	"os/user"
)

// Actions run on Linux, Windows and macOS; root actions never run elsewhere.
func checkRootOwned(string) error {
	return errors.New("actions run on Linux, Windows and macOS servers only")
}

// checkActionsFileTrusted: actions don't run here, so there's nothing to trust.
func checkActionsFileTrusted(string) error { return nil }

// runGroup: elsewhere the default (kill the process) applies.
func runGroup(cmd *exec.Cmd) error { return cmd.Run() }

// runAsUser: switching users is Linux and macOS only here.
func runAsUser(*exec.Cmd, *user.User) error {
	return errors.New("actions run on Linux, Windows and macOS servers only")
}

func securePrivateDir(string) error { return errors.New("actions don't run here") }

func lookupMacUser(name string) (*user.User, error) { return user.Lookup(name) }
func consoleUID() int                               { return -1 }
func fileOwner(string) int                          { return -1 }
