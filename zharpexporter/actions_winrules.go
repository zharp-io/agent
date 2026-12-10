package zharpexporter

// The Windows rules for the built-ins that don't go through a Windows API: which service names
// are valid, which services are never touched, and the argv of the actions run as programs.
// Plain Go, so the tests check them on every system; the Service Control Manager, the job
// objects and the file permissions are in actions_windows.go.

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// WindowsServiceName is the agent's own service (dist/cli_svc_windows.go).
const WindowsServiceName = "ZharpCollector"

// A Service Control Manager name: anything but slashes and control characters, at most 256.
var windowsServiceRe = regexp.MustCompile(`^[^\\/\x00-\x1f\-][^\\/\x00-\x1f]{0,255}$`)

// normalizeWindowsService checks a service's name (the short name, "Spooler", not its display
// name). Names are kept as given: the Service Control Manager ignores case.
func normalizeWindowsService(name string) (string, error) {
	n := strings.TrimSpace(name)
	if !windowsServiceRe.MatchString(n) {
		return "", fmt.Errorf("%q is not a Windows service name", name)
	}
	return n, nil
}

// windowsCritical are services Windows can't run without, its security tools and what a person
// needs to get in and fix things: stopping or restarting them from Zharp could take the server
// down or leave it open. Lower case.
var windowsCritical = map[string]bool{
	// Security: Defender, its network inspection and health, the firewall and its filtering engine.
	"windefend": true, "wdnissvc": true, "sense": true, "securityhealthservice": true, "mpssvc": true, "bfe": true,
	// The core: RPC, DCOM, the event log, WMI, sessions, accounts, power and devices.
	"rpcss": true, "rpceptmapper": true, "dcomlaunch": true, "eventlog": true, "winmgmt": true, "lsm": true,
	"samss": true, "power": true, "plugplay": true, "brokerinfrastructure": true, "systemeventsbroker": true,
	"coremessagingregistrar": true, "staterepository": true, "profsvc": true, "usermanager": true,
	"gpsvc": true, "cryptsvc": true, "keyiso": true, "appinfo": true, "schedule": true, "trustedinstaller": true,
	// Networking the server needs to stay reachable.
	"nsi": true, "dhcp": true, "dnscache": true,
	// Domain controllers: Active Directory and logons.
	"ntds": true, "netlogon": true, "kdc": true,
}

// windowsWayIn are how people reach the server to fix it: they may be restarted, not stopped.
var windowsWayIn = map[string]bool{"termservice": true, "sshd": true, "winrm": true}

// protectedWindowsService says why a service can't be acted on from Zharp, or "".
func protectedWindowsService(name, verb string) string {
	n := strings.ToLower(strings.TrimSpace(name))
	switch {
	case n == strings.ToLower(WindowsServiceName):
		return "the Zharp agent's own service can't be restarted or stopped from Zharp"
	case windowsCritical[n]:
		return name + " is part of the operating system and can't be changed from Zharp"
	case verb == "stop" && windowsWayIn[n]:
		return "stopping " + name + " would lock everyone out of the server; restart it instead"
	}
	return ""
}

// buildWindowsArgv is the argv of the Windows actions that run a program, all as LocalSystem (the
// agent's own account): custom actions, Block and Unblock IPs (PowerShell, actions_winfw.go) and
// reboot-server. Services go through the Service Control Manager (actions_windows.go).
func buildWindowsArgv(def actionDef, p actionParams) ([]string, error) {
	if !def.Builtin {
		if len(def.argv) == 0 {
			return nil, errors.New("no command")
		}
		return fillArgv(def.argv, p.Custom), nil
	}
	switch def.ID {
	case "block-ips", "unblock-ips":
		return firewallArgv(p.IPs, def.ID == "unblock-ips")
	case "reboot-server":
		// shutdown's own countdown, RebootDelay as on Linux, so the result reaches Zharp first.
		return []string{windowsSystem32() + `\shutdown.exe`, "/r", "/t", strconv.Itoa(int(RebootDelay / time.Second)), "/c", "Reboot asked for from Zharp"}, nil
	}
	return nil, fmt.Errorf("no command for %q on Windows", def.ID)
}

// windowsSystem32 is C:\Windows\System32 (wherever Windows is).
func windowsSystem32() string {
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	return root + `\System32`
}

// powershellPath is Windows PowerShell, which every Windows Server has (NetSecurity included).
func powershellPath() string {
	return windowsSystem32() + `\WindowsPowerShell\v1.0\powershell.exe`
}
