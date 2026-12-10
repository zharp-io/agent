//go:build windows

package main

// `zharp-collector actions enable|disable|status` on Windows, in PowerShell as Administrator.
// The agent's service runs as LocalSystem and does the root actions itself, so there is no
// sudoers entry and no zharp-actions user: enable writes the marker and an example actions.yaml
// in %ProgramData%\Zharp (changeable by Administrators and SYSTEM only: the agent refuses them
// otherwise), makes the server's key pair in the state folder only they can open, and restarts
// the service.

import (
	"fmt"
	"os"
	"os/exec"
	"time"

	zharpexporter "github.com/zharp-io/agent/zharpexporter"
	"golang.org/x/sys/windows"
)

func actionsNeedAdministrator() {
	if !windows.GetCurrentProcessToken().IsElevated() {
		fmt.Fprintln(os.Stderr, "  [!] Run this in PowerShell as Administrator.")
		os.Exit(1)
	}
}

// writeLockedFile writes path and leaves it changeable by Administrators and SYSTEM only.
func writeLockedFile(path, content string) {
	tmp := path + ".new"
	if err := os.WriteFile(tmp, []byte(content), 0o644); err != nil {
		fatalf("write %s: %v", path, err)
	}
	if err := lockChecksACL(tmp, false); err != nil {
		os.Remove(tmp) //nolint:errcheck
		fatalf("protect %s: %v", path, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		fatalf("write %s: %v", path, err)
	}
}

func actionsEnableWindows() {
	actionsNeedAdministrator()
	fmt.Println()
	if err := os.MkdirAll(zharpexporter.ActionsDir, 0o755); err != nil {
		fatalf("create %s: %v", zharpexporter.ActionsDir, err)
	}
	if err := lockChecksACL(zharpexporter.ActionsDir, true); err != nil {
		fatalf("protect %s: %v", zharpexporter.ActionsDir, err)
	}

	if _, err := os.Stat(zharpexporter.ActionsFile); os.IsNotExist(err) {
		writeLockedFile(zharpexporter.ActionsFile, zharpexporter.ActionsYAMLExampleWindows)
		uiOK("Custom actions → " + zharpexporter.ActionsFile + " (empty, with an example)")
	} else if err := zharpexporter.ActionsFileTrusted(zharpexporter.ActionsFile); err != nil {
		uiWarn("Custom actions: " + zharpexporter.ActionsFile + " is ignored until only Administrators and SYSTEM can change it (" + err.Error() + ")")
	} else {
		uiOK("Custom actions: " + zharpexporter.ActionsFile + " (kept)")
	}

	if err := zharpexporter.SecurePrivateDir(zharpexporter.ActionsStateDir); err != nil {
		uiWarn("Couldn't prepare " + zharpexporter.ActionsStateDir + ": " + err.Error())
	}
	if id, created, err := zharpexporter.AgentKeyID(zharpexporter.DefaultActionsKeyFile); err != nil {
		uiWarn("This server's key pair couldn't be made (" + err.Error() + "); the agent tries again when it starts.")
	} else if created {
		uiOK("This server's key pair → " + zharpexporter.DefaultActionsKeyFile + " (key " + id + "; the private key never leaves this server)")
	} else {
		uiOK("This server's key pair: kept (key " + id + ")")
	}
	uiOK("Local actions log → " + zharpexporter.DefaultActionsLogFile)
	if signingKeySource() == "" {
		uiWarn("This agent has no Zharp signing key: every action will be refused. Set actions_public_key in " + installConfigFile() + ".")
	}

	// The marker last: actions are on only once everything they need is in place.
	writeLockedFile(zharpexporter.ActionsMarker, "Actions allowed by `zharp-collector actions enable` at "+time.Now().UTC().Format(time.RFC3339)+"\n")
	uiOK("Actions allowed on this server.")
	restartForActions()
	uiDimMsg("An Admin also has to turn on \"Allow actions on this server\" in Zharp.")
	fmt.Println()
}

func actionsDisableWindows() {
	actionsNeedAdministrator()
	fmt.Println()
	if err := os.Remove(zharpexporter.ActionsMarker); err != nil && !os.IsNotExist(err) {
		fatalf("remove %s: %v", zharpexporter.ActionsMarker, err)
	}
	uiOK("Actions are no longer allowed on this server.")
	uiDimMsg(zharpexporter.ActionsFile + " is kept for next time.")
	if out, _ := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command",
		"@(Get-NetFirewallRule -Group "+zharpexporter.FirewallGroup+" -ErrorAction SilentlyContinue).Count").Output(); len(out) > 0 && string(out[0]) != "0" {
		uiWarn("Addresses blocked from Zharp stay blocked until their block ends. See them: Get-NetFirewallRule -Group " + zharpexporter.FirewallGroup)
	}
	if os.Getenv("ZHARP_ACTIONS") != "" {
		uiWarn("ZHARP_ACTIONS is set in this shell; remove it from the service's environment too.")
	}
	restartForActions()
	fmt.Println()
}

func actionsStatusWindows() {
	fmt.Println()
	if _, err := os.Stat(zharpexporter.ActionsMarker); err != nil {
		uiInfo("Actions: not allowed on this server (zharp-collector actions enable, as Administrator)")
	} else if err := zharpexporter.ActionsFileTrusted(zharpexporter.ActionsMarker); err != nil {
		uiWarn("Actions: " + zharpexporter.ActionsMarker + " is ignored (" + err.Error() + ")")
	} else {
		uiOK("Actions: allowed on this server (" + zharpexporter.ActionsMarker + ")")
	}
	uiInfo("Custom actions file: " + zharpexporter.ActionsFile)
	if _, err := os.Stat(zharpexporter.ActionsFile); err == nil {
		if err := zharpexporter.ActionsFileTrusted(zharpexporter.ActionsFile); err != nil {
			uiWarn("It is ignored: " + err.Error())
		}
	}
	if _, err := os.Stat(zharpexporter.ActionsTargetsFile); err == nil {
		uiInfo("Targets limited by " + zharpexporter.ActionsTargetsFile)
	} else {
		uiDimMsg("Targets: everything the agent reports (limit them in " + zharpexporter.ActionsTargetsFile + ")")
	}
	switch src := signingKeySource(); src {
	case "":
		uiWarn("Signing key: none, so every action is refused (actions_public_key in " + installConfigFile() + ")")
	default:
		uiOK("Signing key: " + src)
	}
	uiInfo("Local actions log: " + zharpexporter.DefaultActionsLogFile)
	if raw, err := os.ReadFile(zharpexporter.DefaultActionsKeyFile); err == nil && len(raw) > 0 {
		uiOK("This server's key pair: " + zharpexporter.DefaultActionsKeyFile)
	} else {
		uiInfo("This server's key pair: not made yet (the agent makes it when actions are on)")
	}
	uiDimMsg("Custom actions run as LocalSystem, the agent's own account")
	uiDimMsg("Blocked addresses: Get-NetFirewallRule -Group " + zharpexporter.FirewallGroup)
	if _, err := os.Stat(`\\.\pipe\docker_engine`); err == nil {
		uiDimMsg("Docker: found")
	} else {
		uiDimMsg("Docker: not found (container actions aren't offered)")
	}
	fmt.Println()
}
