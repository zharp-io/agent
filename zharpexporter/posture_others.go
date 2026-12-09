//go:build !linux

package zharpexporter

import (
	"context"
	"runtime"
)

// collectPosture: Security · Servers reads Linux servers. Elsewhere the report says what OS it is
// and nothing else, so the Servers tab can say the checks aren't available there.
func collectPosture(ctx context.Context) posture {
	return posture{OS: runtime.GOOS, Listening: []listeningPort{}, RootProcesses: []string{}, Processes: []string{}, Raw: []string{}, Updates: updatesPosture{Packages: []string{}, Error: "not checked on " + runtime.GOOS}}
}
