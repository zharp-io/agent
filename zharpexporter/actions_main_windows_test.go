//go:build windows

package zharpexporter

import (
	"os"
	"testing"
)

// The shared action tests describe the Linux agent (systemd, nft, sudo, a root-owned
// /etc/zharp), so on Windows they run as one too. The Windows tests (actions_windows_test.go)
// switch to Windows themselves with useWindows.
func TestMain(m *testing.M) {
	onWindows = false
	builtinActions = builtinsFor("linux")
	actionsFileTrusted = func(string) error { return nil }
	os.Exit(m.Run())
}
