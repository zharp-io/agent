//go:build darwin

package main

// `sudo zharp-collector actions enable|disable|status` on macOS. The agent's LaunchDaemon runs as
// root and does the root actions itself (launchctl, pfctl, shutdown), so there is no sudoers
// entry and no root helper. enable writes, all owned by root and writable by nobody else (the
// agent ignores them otherwise):
//
//	/etc/zharp/actions.enabled   the marker
//	/etc/zharp/actions.yaml      custom actions, an example when there is none
//	/etc/zharp/block.pf          the pf anchor's rule for Block IPs
//
// creates the hidden zharp-actions account custom actions run as by default (no shell, no home,
// no password, no groups but its own), makes the server's key pair in the agent's state folder
// (root's alone), and restarts the agent. /etc/pf.conf is not touched.

import (
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	zharpexporter "github.com/zharp-io/agent/zharpexporter"
)

func actionsNeedMacRoot() {
	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "  [!] Run this with sudo.")
		os.Exit(1)
	}
}

func actionsEnableMac() {
	actionsNeedMacRoot()
	fmt.Println()
	if err := os.MkdirAll(zharpexporter.ActionsDir, 0o755); err != nil {
		fatalf("create %s: %v", zharpexporter.ActionsDir, err)
	}
	_ = os.Chown(zharpexporter.ActionsDir, 0, 0)
	_ = os.Chmod(zharpexporter.ActionsDir, 0o755)

	if _, err := os.Stat(zharpexporter.ActionsFile); os.IsNotExist(err) {
		writeRootFile(zharpexporter.ActionsFile, zharpexporter.ActionsYAMLExampleMac, 0o644)
		uiOK("Custom actions → " + zharpexporter.ActionsFile + " (empty, with an example)")
	} else if err := zharpexporter.ActionsFileTrusted(zharpexporter.ActionsFile); err != nil {
		uiWarn("Custom actions: " + zharpexporter.ActionsFile + " is ignored until only root can change it (" + err.Error() + ")")
	} else {
		uiOK("Custom actions: " + zharpexporter.ActionsFile + " (kept)")
	}

	writeRootFile(zharpexporter.PfRulesFile, zharpexporter.PfRules, 0o644)
	uiOK("Block list rule → " + zharpexporter.PfRulesFile + " (pf anchor " + zharpexporter.PfAnchor + "; /etc/pf.conf is not changed)")
	if conf, err := os.ReadFile("/etc/pf.conf"); err == nil && !regexp.MustCompile(`(?m)^\s*anchor\s+"com\.apple/\*"`).Match(conf) {
		uiWarn(`/etc/pf.conf doesn't evaluate the anchor "com.apple/*" (the stock one does): Block IPs will fail until it does.`)
	}

	if err := ensureMacActionsUser(); err != nil {
		uiWarn("Custom actions run as " + zharpexporter.ActionsUser + " by default, and that account couldn't be created: " + err.Error())
	} else {
		uiOK("Custom actions run as " + zharpexporter.ActionsUser + " (hidden, no shell, no home, no password) unless actions.yaml says otherwise")
	}

	if err := zharpexporter.SecurePrivateDir(zharpexporter.ActionsStateDir); err != nil {
		uiWarn("Couldn't prepare " + zharpexporter.ActionsStateDir + ": " + err.Error())
	}
	if id, created, err := zharpexporter.AgentKeyID(zharpexporter.DefaultActionsKeyFile); err != nil {
		uiWarn("This server's key pair couldn't be made (" + err.Error() + "); the agent tries again when it starts.")
	} else if created {
		uiOK("This server's key pair → " + zharpexporter.DefaultActionsKeyFile + " (key " + id + "; the private key never leaves this Mac)")
	} else {
		uiOK("This server's key pair: kept (key " + id + ")")
	}
	if err := os.MkdirAll("/var/log/zharp", 0o750); err != nil {
		uiWarn("Local actions log won't be written: " + err.Error())
	} else {
		uiOK("Local actions log → " + zharpexporter.DefaultActionsLogFile)
	}
	if signingKeySource() == "" {
		uiWarn("This agent has no Zharp signing key: every action will be refused. Set actions_public_key in " + installConfigFile() + ".")
	}

	// The marker last: actions are on only once everything they need is in place.
	writeRootFile(zharpexporter.ActionsMarker, "Actions allowed by `zharp-collector actions enable` at "+time.Now().UTC().Format(time.RFC3339)+"\n", 0o644)
	uiOK("Actions allowed on this Mac.")
	restartForActions()
	uiDimMsg("An Admin also has to turn on \"Allow actions on this server\" in Zharp.")
	fmt.Println()
}

func actionsDisableMac() {
	actionsNeedMacRoot()
	fmt.Println()
	if err := os.Remove(zharpexporter.ActionsMarker); err != nil && !os.IsNotExist(err) {
		fatalf("remove %s: %v", zharpexporter.ActionsMarker, err)
	}
	uiOK("Actions are no longer allowed on this Mac.")
	uiDimMsg(zharpexporter.ActionsFile + " and " + zharpexporter.PfRulesFile + " are kept for next time.")
	if out, _ := exec.Command("/sbin/pfctl", "-a", zharpexporter.PfAnchor, "-t", zharpexporter.PfTable, "-T", "show").Output(); len(strings.TrimSpace(string(out))) > 0 {
		uiWarn("Addresses blocked from Zharp stay blocked until their block ends. See them: sudo pfctl -a " + zharpexporter.PfAnchor + " -t " + zharpexporter.PfTable + " -T show")
	}
	if os.Getenv("ZHARP_ACTIONS") != "" {
		uiWarn("ZHARP_ACTIONS is set in this shell; remove it from the agent's environment too.")
	}
	restartForActions()
	fmt.Println()
}

func actionsStatusMac() {
	fmt.Println()
	if _, err := os.Stat(zharpexporter.ActionsMarker); err != nil {
		uiInfo("Actions: not allowed on this Mac (sudo zharp-collector actions enable)")
	} else if err := zharpexporter.ActionsFileTrusted(zharpexporter.ActionsMarker); err != nil {
		uiWarn("Actions: " + zharpexporter.ActionsMarker + " is ignored (" + err.Error() + ")")
	} else {
		uiOK("Actions: allowed on this Mac (" + zharpexporter.ActionsMarker + ")")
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
	if exec.Command("/usr/bin/id", "-u", zharpexporter.ActionsUser).Run() == nil {
		uiOK("Custom actions user: " + zharpexporter.ActionsUser)
	} else {
		uiWarn("Custom actions user " + zharpexporter.ActionsUser + " is missing (sudo zharp-collector actions enable)")
	}
	uiDimMsg("Services: the daemons in /Library/LaunchDaemons (launchctl)")
	uiDimMsg("Blocked addresses: sudo pfctl -a " + zharpexporter.PfAnchor + " -t " + zharpexporter.PfTable + " -T show")
	fmt.Println()
}

// ensureMacActionsUser creates the hidden zharp-actions account and its group with dscl: a uid and
// gid under 500 (macOS's range for system accounts, which the login window never shows), shell
// /usr/bin/false, home /var/empty, no password.
func ensureMacActionsUser() error {
	name := zharpexporter.ActionsUser
	if exec.Command("/usr/bin/id", "-u", name).Run() == nil {
		return nil
	}
	gid, err := freeMacID("/Groups", "PrimaryGroupID")
	if err != nil {
		return err
	}
	uid, err := freeMacID("/Users", "UniqueID")
	if err != nil {
		return err
	}
	if gid != uid {
		// The same number for both when it's free in both lists, as macOS does for its own.
		if ok, _ := macIDFree("/Groups", "PrimaryGroupID", uid); ok {
			gid = uid
		}
	}
	g, u := "/Groups/"+name, "/Users/"+name
	steps := [][]string{
		{"-create", g},
		{"-create", g, "PrimaryGroupID", strconv.Itoa(gid)},
		{"-create", g, "Password", "*"},
		{"-create", g, "RealName", "Zharp actions"},
		{"-create", u},
		{"-create", u, "UniqueID", strconv.Itoa(uid)},
		{"-create", u, "PrimaryGroupID", strconv.Itoa(gid)},
		{"-create", u, "UserShell", "/usr/bin/false"},
		{"-create", u, "NFSHomeDirectory", "/var/empty"},
		{"-create", u, "RealName", "Zharp actions"},
		{"-create", u, "Password", "*"},
		{"-create", u, "IsHidden", "1"},
	}
	for _, s := range steps {
		if out, err := exec.Command("/usr/bin/dscl", append([]string{"."}, s...)...).CombinedOutput(); err != nil {
			return fmt.Errorf("dscl %s: %s", strings.Join(s, " "), strings.TrimSpace(string(out)))
		}
	}
	return nil
}

// freeMacID is the first number from 400 to 499 no account (or group) uses.
func freeMacID(kind, attr string) (int, error) {
	used, err := macIDs(kind, attr)
	if err != nil {
		return 0, err
	}
	for id := 400; id < 500; id++ {
		if !used[id] {
			return id, nil
		}
	}
	return 0, fmt.Errorf("no free id from 400 to 499 in %s", kind)
}

func macIDFree(kind, attr string, id int) (bool, error) {
	used, err := macIDs(kind, attr)
	return err == nil && !used[id], err
}

// macIDs are the ids in use: `dscl . -list /Users UniqueID` prints "name id" lines.
func macIDs(kind, attr string) (map[int]bool, error) {
	out, err := exec.Command("/usr/bin/dscl", ".", "-list", kind, attr).Output()
	if err != nil {
		return nil, fmt.Errorf("dscl . -list %s %s: %v", kind, attr, err)
	}
	used := map[int]bool{}
	for _, l := range strings.Split(string(out), "\n") {
		f := strings.Fields(l)
		if len(f) < 2 {
			continue
		}
		if n, err := strconv.Atoi(f[len(f)-1]); err == nil {
			used[n] = true
		}
	}
	return used, nil
}
