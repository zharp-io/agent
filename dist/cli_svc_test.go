package main

import (
	"runtime"
	"strings"
	"testing"
)

func TestLeftAfterUninstall(t *testing.T) {
	yes := func(string) bool { return true }
	no := func(string) bool { return false }
	last := func(lines []string) string { return lines[len(lines)-1] }

	if runtime.GOOS == "windows" { // Windows paths only parse as such on Windows
		win := strings.Join(leftAfterUninstall("windows", `C:\Program Files\zharp-collector\zharp-collector.exe`, `C:\ProgramData\Zharp\checks.yaml`, yes), "\n")
		for _, want := range []string{`Remove-Item -Recurse -Force "C:\Program Files\zharp-collector"`, `Remove-Item -Recurse -Force "C:\ProgramData\Zharp"`} {
			if !strings.Contains(win, want) {
				t.Fatalf("windows: missing %q in\n%s", want, win)
			}
		}
	}

	if got := last(leftAfterUninstall("linux", "/usr/local/bin/zharp-collector", "/etc/zharp/checks.yaml", yes)); got != "  sudo rm -rf /usr/local/bin/zharp-collector /etc/zharp" {
		t.Fatalf("linux: %q", got)
	}
	// No Zharp folder, or a checks file moved elsewhere: only the binary is offered.
	if got := last(leftAfterUninstall("linux", "/usr/local/bin/zharp-collector", "/etc/zharp/checks.yaml", no)); got != "  sudo rm -rf /usr/local/bin/zharp-collector" {
		t.Fatalf("no folder: %q", got)
	}
	if got := last(leftAfterUninstall("linux", "/usr/local/bin/zharp-collector", "/home/ops/checks.yaml", yes)); got != "  sudo rm -rf /usr/local/bin/zharp-collector" {
		t.Fatalf("moved checks file: %q", got)
	}
	if got := leftAfterUninstall("linux", "", "/etc/zharp/checks.yaml", no); got != nil {
		t.Fatalf("nothing left should say nothing: %v", got)
	}
}
