//go:build !windows

package zharpexporter

import (
	"context"
	"errors"
	"net"
	"os"
	"time"
)

// The Windows side of actions (actions_windows.go, actions_scm_windows.go) has nothing to do
// elsewhere; these keep the shared code building. onWindows is false here, so none is reached
// outside tests that pretend to be Windows.

var errNotWindows = errors.New("this runs on Windows only")

// processElevated: the agent runs as root (the macOS LaunchDaemon does).
func processElevated() bool { return os.Geteuid() == 0 }

func dialPipe(context.Context, string) (net.Conn, error) { return nil, errNotWindows }

func pipeExists(string) bool { return false }

func listWindowsServices() []serviceInfo { return nil }

func (a *actionRunner) runWindowsService(_ context.Context, _ actionDef, _ actionParams, res *actionResult,
	step func(time.Time, string), finish func(string, string) actionResult, _ func() actionResult) actionResult {
	step(a.now(), "Failed: "+errNotWindows.Error())
	return finish("failed", errNotWindows.Error())
}
