//go:build !linux

package zharpexporter

import (
	"errors"
	"os/exec"
	"os/user"
)

// Actions are Linux-only; root actions never run elsewhere.
func checkRootOwned(string) error { return errors.New("actions run on Linux servers only") }

// killGroupOnCancel: elsewhere the default (kill the process) applies.
func killGroupOnCancel(*exec.Cmd) {}

// runAsUser: switching users is Linux only here.
func runAsUser(*exec.Cmd, *user.User) error { return errors.New("actions run on Linux servers only") }
