//go:build linux

package zharpexporter

import (
	"errors"
	"os/user"
)

// checkActionsFileTrusted: nothing to check here. /etc/zharp is root's, and the root helper
// checks actions.yaml itself before running anything from it as root (checkRootOwned).
func checkActionsFileTrusted(string) error { return nil }

// securePrivateDir: Linux keeps the state folder for the agent's own user (prepareStateDir in
// the CLI), so this is never called here.
func securePrivateDir(string) error { return errors.New("not used on Linux") }

// lookupMacUser, consoleUID and fileOwner are macOS's (actions_owner_darwin.go).
func lookupMacUser(name string) (*user.User, error) { return user.Lookup(name) }
func consoleUID() int                               { return -1 }
func fileOwner(string) int                          { return -1 }
