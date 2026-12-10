package main

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"

	zharpexporter "github.com/zharp-io/agent/zharpexporter"
)

// cliUninstall confirms with the user then removes the service and config.
func cliUninstall() {
	ans := strings.TrimSpace(uiAsk("Remove service and config? [y/N]:"))
	if !strings.EqualFold(ans, "y") {
		fmt.Println("  Aborted.")
		return
	}
	if err := svcUninstall(); err != nil {
		fmt.Printf("  [!] Uninstall encountered errors: %v\n", err)
		return
	}
	removeInspectHelper()
	// Copies an update set aside: the service is gone, so nothing runs them any more.
	cleanupOldBinary()
	uiOK("Service and config removed.")
	exe, _ := installedBinary()
	for _, line := range leftAfterUninstall(runtime.GOOS, exe, zharpexporter.ChecksFile(), pathExists) {
		uiDimMsg(line)
	}
}

func pathExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// leftAfterUninstall says what uninstall leaves on purpose and how to remove it: the binary
// (Windows can't delete a running program, and this is the program doing the uninstall) and
// Zharp's folder with checks.yaml and actions.yaml, which people write themselves. A checks file
// moved elsewhere (ZHARP_CHECKS_FILE) is not offered for removal.
func leftAfterUninstall(goos, exe, checksFile string, exists func(string) bool) []string {
	dir, base := path.Dir, path.Base
	if goos == "windows" {
		dir, base = filepath.Dir, filepath.Base
	}
	files := dir(checksFile)
	keepFiles := checksFile != "" && strings.EqualFold(base(files), "zharp") && exists(files)
	if exe == "" && !keepFiles {
		return nil
	}
	lines := []string{"Left in place:"}
	var paths []string
	if exe != "" {
		lines = append(lines, "  "+exe+" (this program)")
		if goos == "windows" {
			paths = append(paths, dir(exe))
		} else {
			paths = append(paths, exe)
		}
	}
	if keepFiles {
		lines = append(lines, "  "+files+" (checks.yaml and actions.yaml, which you may have written)")
		paths = append(paths, files)
	}
	lines = append(lines, "To remove them too:")
	if goos == "windows" {
		for _, p := range paths {
			lines = append(lines, fmt.Sprintf(`  Remove-Item -Recurse -Force "%s"`, p))
		}
		return lines
	}
	return append(lines, "  sudo rm -rf "+strings.Join(paths, " "))
}
