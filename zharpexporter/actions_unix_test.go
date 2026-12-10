//go:build linux || darwin

package zharpexporter

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A run that times out is killed with everything it started: nothing it left in the background
// gets to run on.
func TestRunArgvKillsTheGroupAtTimeout(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "survived")
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, code, err := runArgv(ctx, []string{"/bin/sh", "-c", "(sleep 2; touch " + marker + ") & sleep 30"}, true, 4096)
	if err == nil || code == 0 {
		t.Fatalf("not killed: %d %v", code, err)
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Fatalf("took %s", took)
	}
	time.Sleep(2500 * time.Millisecond)
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("a child outlived the timeout")
	}
}

// A command that leaves something running in the background with its output open (shutdown -r
// +1 does) still succeeded.
func TestRunArgvBackgroundChildKeepsOutput(t *testing.T) {
	out, code, err := runArgv(context.Background(), []string{"/bin/sh", "-c", "echo scheduled; sleep 4 &"}, true, 4096)
	if err != nil || code != 0 || strings.TrimSpace(string(out)) != "scheduled" {
		t.Fatalf("%q %d %v", out, code, err)
	}
}

// Custom actions on macOS get none of the agent's environment.
func TestRunArgvAsCleanEnvironment(t *testing.T) {
	t.Setenv("ZHARP_API_KEY", "zh_secret")
	out, code, err := runArgvAs(context.Background(), "root", []string{"/usr/bin/env"}, true, 4096)
	if err != nil || code != 0 {
		t.Fatalf("%q %d %v", out, code, err)
	}
	if strings.Contains(string(out), "zh_secret") || !strings.Contains(string(out), "PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin") {
		t.Fatalf("environment:\n%s", out)
	}
}
