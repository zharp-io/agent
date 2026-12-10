//go:build darwin

package zharpexporter

import (
	"os"
	"testing"
)

// The shared action tests describe the Linux agent (systemd, nft, sudo, a root-owned
// /etc/zharp), so on macOS they run as one too. The macOS tests (actions_mac_test.go) switch to
// macOS themselves with useMac.
func TestMain(m *testing.M) {
	onMac = false
	builtinActions = builtinsFor("linux")
	actionsFileTrusted = func(string) error { return nil }
	os.Exit(m.Run())
}
