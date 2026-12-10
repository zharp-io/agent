//go:build darwin

package zharpexporter

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"strings"
	"syscall"
	"time"
)

// checkActionsFileTrusted: the agent runs as root on macOS and runs what actions.yaml says itself
// (there is no root helper to re-check it), so the marker, actions.yaml and actions-targets count
// only when root owns them and nobody else can write them.
func checkActionsFileTrusted(path string) error { return checkRootOwned(path) }

// securePrivateDir makes dir (the agent's state folder: the server's private key, the actions
// state, the blocked addresses) root's alone: owned by root, 0700.
func securePrivateDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.Chown(dir, 0, 0); err != nil {
		return fmt.Errorf("chown %s: %w", dir, err)
	}
	return os.Chmod(dir, 0o700)
}

// lookupMacUser finds an account. Agents are built without cgo, and then Go's own lookup reads
// only /etc/passwd, which on macOS lists the system accounts but not the ones made with dscl or
// System Settings; id asks Open Directory.
func lookupMacUser(name string) (*user.User, error) {
	if u, err := user.Lookup(name); err == nil {
		return u, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	uid, err := exec.CommandContext(ctx, "/usr/bin/id", "-u", name).Output()
	if err != nil {
		return nil, fmt.Errorf("no user %s on this Mac", name)
	}
	gid, err := exec.CommandContext(ctx, "/usr/bin/id", "-g", name).Output()
	if err != nil {
		return nil, fmt.Errorf("no user %s on this Mac", name)
	}
	return &user.User{Username: name, Uid: strings.TrimSpace(string(uid)), Gid: strings.TrimSpace(string(gid))}, nil
}

// consoleUID is the user signed in at the Mac's screen (who owns /dev/console); -1 when nobody is.
func consoleUID() int {
	fi, err := os.Stat("/dev/console")
	if err != nil {
		return -1
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st.Uid == 0 {
		return -1
	}
	return int(st.Uid)
}

// fileOwner is a file's owner uid; -1 when it can't be read.
func fileOwner(path string) int {
	fi, err := os.Stat(path)
	if err != nil {
		return -1
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return -1
	}
	return int(st.Uid)
}
