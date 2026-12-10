package zharpexporter

// systemd services: the Restart / Stop / Start service built-ins, and the list of services they
// can act on, which the agent advertises with its actions block (Zharp shows them on the server's
// Processes tab).
//
// Listing runs `systemctl list-units` as the agent's own user (no privileges needed). Acting
// needs root, so it goes through sudo and this binary's root helper (`zharp-collector actions
// root-service restart|stop|start <unit>`), which checks again as root that actions are on, the
// unit name is a plain service name, the unit isn't protected, it exists, and it is in the
// actions-targets list if there is one, then runs `systemctl <verb> -- <unit>` with exec (never a
// shell).

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

// serviceInfo is one systemd service as advertised.
type serviceInfo struct {
	Name        string `json:"name"`
	Active      string `json:"active"` // active | inactive | failed | activating | deactivating
	Sub         string `json:"sub"`    // running | exited | dead | failed ...
	Description string `json:"description,omitempty"`
}

const (
	maxServices       = 300
	servicesEvery     = time.Minute
	serviceActionTO   = 90 * time.Second
	maxServiceDescLen = 80
)

// A service unit name: letters, digits and ":_.@-" (systemd's own escapes are left out).
var unitRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9:_.@-]{0,240}\.service$`)

// normalizeUnit checks a service name and adds ".service" when it's left off. On Windows it
// checks a Service Control Manager name instead (normalizeWindowsService), on macOS a launchd
// label (normalizeLaunchdLabel).
func normalizeUnit(name string) (string, error) {
	if onWindows {
		return normalizeWindowsService(name)
	}
	if onMac {
		return normalizeLaunchdLabel(name)
	}
	n := strings.TrimSpace(name)
	if n != "" && !strings.HasSuffix(n, ".service") {
		n += ".service"
	}
	if !unitRe.MatchString(n) || strings.HasSuffix(n, "@.service") {
		return "", fmt.Errorf("%q is not a systemd service name", name)
	}
	return n, nil
}

// protectedService says why a service can't be acted on from Zharp, or "". The agent itself
// (restarting it would cut the run off), systemd's own units, D-Bus, logins and the rescue
// targets are never touched; SSH can be restarted but not stopped, so the way in stays open.
func protectedService(unit, verb string) string {
	if onWindows {
		return protectedWindowsService(unit, verb)
	}
	if onMac {
		return protectedMacService(unit, verb)
	}
	base := strings.TrimSuffix(unit, ".service")
	switch {
	case base == AgentUser:
		return "the Zharp agent's own service can't be restarted or stopped from Zharp"
	case strings.HasPrefix(base, "systemd-"), base == "init", base == "dbus", base == "dbus-broker",
		strings.HasPrefix(base, "user@"), strings.HasPrefix(base, "user-runtime-dir@"),
		strings.HasPrefix(base, "getty@"), strings.HasPrefix(base, "serial-getty@"), strings.HasPrefix(base, "autovt@"),
		base == "emergency", base == "rescue", base == "polkit", base == "sudo":
		return unit + " is part of the operating system and can't be changed from Zharp"
	case verb == "stop" && (base == "ssh" || base == "sshd" || base == "openssh-server"):
		return "stopping SSH would lock everyone out; restart it instead"
	}
	return ""
}

// parseServiceList reads `systemctl list-units --type=service --all --no-legend --plain`.
func parseServiceList(out []byte) []serviceInfo {
	var list []serviceInfo
	sc := bufio.NewScanner(strings.NewReader(string(out)))
	for sc.Scan() {
		f := strings.Fields(strings.TrimLeft(sc.Text(), "●* "))
		if len(f) < 4 || f[1] != "loaded" {
			continue
		}
		unit, err := normalizeUnit(f[0])
		if err != nil || unit != f[0] || protectedService(unit, "restart") != "" {
			continue
		}
		desc := strings.Join(f[4:], " ")
		if len(desc) > maxServiceDescLen {
			desc = strings.ToValidUTF8(desc[:maxServiceDescLen], "")
		}
		list = append(list, serviceInfo{Name: unit, Active: f[2], Sub: f[3], Description: desc})
		if len(list) == maxServices {
			break
		}
	}
	return list
}

// hasSystemd: the host runs systemd (the same check systemd's own tools use).
func hasSystemd() bool {
	_, err := os.Stat("/run/systemd/system")
	return err == nil
}

// SystemctlPath is where systemctl lives.
func SystemctlPath() string {
	for _, p := range []string{"/usr/bin/systemctl", "/bin/systemctl"} {
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			return p
		}
	}
	if p, err := exec.LookPath("systemctl"); err == nil {
		return p
	}
	return "/usr/bin/systemctl"
}

// listServices asks systemd (on Windows the Service Control Manager, on macOS launchd) for its
// services; nil when there is none.
func (a *actionRunner) listServices() []serviceInfo {
	if onWindows {
		return listWindowsServices()
	}
	if onMac {
		return a.listMacServices()
	}
	if !a.systemd() {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, _, err := a.exec(ctx, []string{SystemctlPath(), "list-units", "--type=service", "--all", "--no-legend", "--plain", "--no-pager"}, false, 1<<20)
	if err != nil && len(out) == 0 {
		return nil
	}
	return parseServiceList(out)
}

// serviceState is the unit's state after an action, for the run's steps.
func (a *actionRunner) serviceState(ctx context.Context, unit string) string {
	sctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, _, err := a.exec(sctx, []string{SystemctlPath(), "show", "-p", "ActiveState", "-p", "SubState", "--", unit}, false, 4096)
	if err != nil {
		return ""
	}
	var active, sub string
	for _, l := range strings.Split(string(out), "\n") {
		k, v, _ := strings.Cut(strings.TrimSpace(l), "=")
		switch k {
		case "ActiveState":
			active = v
		case "SubState":
			sub = v
		}
	}
	if active == "" {
		return ""
	}
	if sub != "" && sub != active {
		return active + " (" + sub + ")"
	}
	return active
}

// serviceLogLines are the unit's first journal lines since it (re)started. The agent's user may
// not be allowed to read the journal; then there are none.
func (a *actionRunner) serviceLogLines(unit string, since time.Time) []string {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, _, err := a.exec(ctx, []string{"journalctl", "-u", unit, "--since", "@" + fmt.Sprint(since.Unix()), "-n", fmt.Sprint(maxLogLines), "--no-pager", "-o", "cat"}, false, 64*1024)
	if err != nil && len(out) == 0 {
		return nil
	}
	return firstLines(out)
}

// RootService restarts, stops or starts one service, as root (the sudoers entry). Returns
// systemctl's exit code.
func RootService(verb, name string) (int, error) {
	if err := rootActionsAllowed(); err != nil {
		return 1, err
	}
	switch verb {
	case "restart", "stop", "start":
	default:
		return 1, fmt.Errorf("%q is not restart, stop or start", verb)
	}
	unit, err := normalizeUnit(name)
	if err != nil {
		return 1, err
	}
	if why := protectedService(unit, verb); why != "" {
		return 1, errors.New(why)
	}
	if err := rootServiceInScope(unit); err != nil {
		return 1, err
	}
	systemctl := SystemctlPath()
	ctx, cancel := context.WithTimeout(context.Background(), serviceActionTO)
	defer cancel()
	out, err := exec.CommandContext(ctx, systemctl, "show", "-p", "LoadState", "--value", "--", unit).Output()
	if err != nil || strings.TrimSpace(string(out)) != "loaded" {
		return 1, fmt.Errorf("there is no service %s on this server", unit)
	}
	return runInherit(ctx, []string{systemctl, verb, "--", unit})
}

// rootServiceInScope re-checks actions-targets as root (the file is root-owned).
func rootServiceInScope(unit string) error {
	data, err := os.ReadFile(ActionsTargetsFile)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("can't read %s: %v", ActionsTargetsFile, err)
	}
	scope, _ := parseTargetsFile(data)
	if !targetInScope(scope, signedTarget{Kind: targetService, Name: unit}) {
		return fmt.Errorf("service:%s is not in %s", unit, ActionsTargetsFile)
	}
	return nil
}
