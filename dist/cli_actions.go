package main

// `zharp-collector actions enable|disable|status`: the server-side switch for Actions and
// approvals (zharp-backend-data/docs/actions-approvals.md). Zharp can only run actions on a
// server whose owner turned them on here AND whose Admin allowed them in Zharp.
//
//   enable   writes /etc/zharp/actions.enabled (the marker the agent checks), an actions.yaml with
//            a commented example if there is none, isolate.nft and block.nft (the firewall the
//            root actions load), and a narrow /etc/sudoers.d/zharp-actions; creates the
//            unprivileged zharp-actions user custom actions run as by default, and this server's
//            own key pair (the private key stays in /var/lib/zharp-collector/actions-key, 0600,
//            owned by the agent's user); restarts the service.
//   disable  removes the marker and the sudoers file and restarts the service. actions.yaml and
//            the nft files stay; a server that is isolated right now stays isolated.
//   status   says what is on.
//
// root-block, root-run, root-service and root-reboot are not for people: they are what sudoers lets the agent's user run as
// root, and they re-check everything before running (zharpexporter/actions_root.go).
//
// On Windows (cli_actions_windows.go) enable writes %ProgramData%\Zharp\actions.enabled and an
// example actions.yaml, both changeable by Administrators and SYSTEM only, makes the server's key
// pair in a state folder only they can open, and restarts the service; the agent runs as
// LocalSystem, so there is no sudoers entry and no zharp-actions user. On macOS
// (cli_actions_darwin.go) the agent runs as root: enable writes the marker, an example
// actions.yaml and the pf anchor's rule in /etc/zharp (root-owned), creates the hidden
// zharp-actions account with dscl, makes the key pair, and restarts the agent; no sudoers entry.

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	zharpexporter "github.com/zharp-io/agent/zharpexporter"
)

// serviceUser is the user the collector service runs as (cli_svc_linux.go).
const serviceUser = "zharp-collector"

func cliActions() {
	args := os.Args[2:]
	if len(args) == 0 {
		actionsUsage()
		os.Exit(2)
	}
	if runtime.GOOS == "windows" {
		if run, ok := map[string]func(){"enable": actionsEnableWindows, "disable": actionsDisableWindows, "status": actionsStatusWindows}[args[0]]; ok {
			run()
			return
		}
	}
	if runtime.GOOS == "darwin" {
		if run, ok := map[string]func(){"enable": actionsEnableMac, "disable": actionsDisableMac, "status": actionsStatusMac}[args[0]]; ok {
			run()
			return
		}
	}
	switch args[0] {
	case "enable":
		actionsEnable()
	case "disable":
		actionsDisable()
	case "status":
		actionsStatus()
	case "root-block":
		needSudo()
		exitRoot(zharpexporter.RootBlock(args[1:]))
	case "root-run":
		needSudo()
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, "usage: zharp-collector actions root-run <id> [param=value...]")
			os.Exit(2)
		}
		exitRoot(zharpexporter.RootRun(args[1], args[2:]))
	case "root-service":
		needSudo()
		if len(args) != 3 {
			fmt.Fprintln(os.Stderr, "usage: zharp-collector actions root-service restart|stop|start <unit>")
			os.Exit(2)
		}
		exitRoot(zharpexporter.RootService(args[1], args[2]))
	case "root-reboot":
		needSudo()
		if len(args) != 1 {
			fmt.Fprintln(os.Stderr, "usage: zharp-collector actions root-reboot")
			os.Exit(2)
		}
		exitRoot(zharpexporter.RootReboot())
	default:
		actionsUsage()
		os.Exit(2)
	}
}

func actionsUsage() {
	fmt.Println()
	if runtime.GOOS == "windows" {
		fmt.Println("  Usage (PowerShell as Administrator): zharp-collector actions enable|disable|status")
	} else {
		fmt.Println("  Usage: sudo zharp-collector actions enable|disable|status")
	}
	fmt.Println()
	file := "/etc/zharp/actions.yaml"
	if runtime.GOOS == "windows" {
		file = zharpexporter.ActionsFile
	}
	fmt.Println("    enable    Let people run actions on this server from Zharp (restart a container or a")
	fmt.Println("              service, block IPs, custom actions from " + file + ").")
	fmt.Println("              An Admin also has to allow actions on this server in Zharp.")
	fmt.Println("    disable   Stop allowing actions.")
	fmt.Println("    status    Show whether actions are allowed.")
	fmt.Println()
}

// needSudo: the root helpers only run as root (through the sudoers entry).
func needSudo() {
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "zharp-collector actions: root helpers run as root through sudo only")
		os.Exit(1)
	}
}

func exitRoot(code int, err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		if code == 0 {
			code = 1
		}
	}
	os.Exit(code)
}

func actionsNeedLinuxRoot() {
	if runtime.GOOS != "linux" {
		fmt.Fprintln(os.Stderr, "  [!] Actions run on Linux, Windows and macOS servers.")
		os.Exit(1)
	}
	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "  [!] Run this with sudo.")
		os.Exit(1)
	}
}

func actionsEnable() {
	actionsNeedLinuxRoot()
	fmt.Println()
	if err := os.MkdirAll(zharpexporter.ActionsDir, 0o755); err != nil {
		fatalf("create %s: %v", zharpexporter.ActionsDir, err)
	}
	_ = os.Chown(zharpexporter.ActionsDir, 0, 0)
	_ = os.Chmod(zharpexporter.ActionsDir, 0o755)

	if _, err := os.Stat(zharpexporter.ActionsFile); os.IsNotExist(err) {
		writeRootFile(zharpexporter.ActionsFile, zharpexporter.ActionsYAMLExample, 0o644)
		uiOK("Custom actions → " + zharpexporter.ActionsFile + " (empty, with an example)")
	} else {
		uiOK("Custom actions: " + zharpexporter.ActionsFile + " (kept)")
	}

	hosts, ips := zharpAddresses()
	writeRootFile(zharpexporter.IsolateFile, buildIsolateNft(hosts, ips, sshPorts()), 0o644)
	if len(ips) == 0 {
		uiWarn("Couldn't resolve Zharp's addresses: while isolated this server won't report to Zharp.")
		uiDimMsg("Run `sudo zharp-collector actions enable` again once DNS works.")
	}
	uiOK("Isolation rules → " + zharpexporter.IsolateFile)
	writeRootFile(zharpexporter.BlockFile, blockNft, 0o644)
	uiOK("Block list rules → " + zharpexporter.BlockFile)

	if err := ensureActionsUser(); err != nil {
		uiWarn("Custom actions run as " + zharpexporter.ActionsUser + " by default, and that user couldn't be created: " + err.Error())
	} else {
		uiOK("Custom actions run as " + zharpexporter.ActionsUser + " (no shell, no home, no privileges) unless actions.yaml says otherwise")
	}

	if err := writeSudoers(buildSudoers(zharpexporter.NftPath(), zharpexporter.SelfPath())); err != nil {
		uiWarn("Root actions (services, block IPs, isolate, custom actions not run as the agent) won't work: " + err.Error())
	} else {
		uiOK("Root actions allowed for " + serviceUser + " → " + zharpexporter.ActionsSudoers)
	}

	// The agent remembers request ids (refusing replays across restarts) in its state folder,
	// and keeps the server's own record of every request in /var/log/zharp/actions.log.
	if err := prepareStateDir(); err != nil {
		uiWarn("Couldn't prepare " + installStateDir() + ": " + err.Error())
	}
	if id, created, err := ensureServerKey(); err != nil {
		uiWarn("This server's key pair couldn't be made (" + err.Error() + "); the agent tries again when it starts.")
	} else if created {
		uiOK("This server's key pair → " + zharpexporter.DefaultActionsKeyFile + " (key " + id + "; the private key never leaves this server)")
	} else {
		uiOK("This server's key pair: kept (key " + id + ")")
	}
	if err := prepareActionsLogDir(); err != nil {
		uiWarn("Local actions log won't be written: " + err.Error())
	} else {
		uiOK("Local actions log → " + zharpexporter.DefaultActionsLogFile)
	}
	if signingKeySource() == "" {
		uiWarn("This agent has no Zharp signing key: every action will be refused. Set actions_public_key in " + installConfigFile() + ".")
	}

	// The marker last: actions are on only once everything they need is in place.
	writeRootFile(zharpexporter.ActionsMarker, "Actions allowed by `zharp-collector actions enable` at "+time.Now().UTC().Format(time.RFC3339)+"\n", 0o644)
	uiOK("Actions allowed on this server.")
	restartForActions()
	uiDimMsg("An Admin also has to turn on \"Allow actions on this server\" in Zharp.")
	fmt.Println()
}

func actionsDisable() {
	actionsNeedLinuxRoot()
	fmt.Println()
	for _, f := range []string{zharpexporter.ActionsMarker, zharpexporter.ActionsSudoers} {
		if err := os.Remove(f); err != nil && !os.IsNotExist(err) {
			fatalf("remove %s: %v", f, err)
		}
	}
	uiOK("Actions are no longer allowed on this server.")
	uiDimMsg(zharpexporter.ActionsFile + " and the nft files are kept for next time.")
	if exec.Command(zharpexporter.NftPath(), "list", "table", "inet", zharpexporter.IsolateTable).Run() == nil {
		uiWarn("This server is isolated right now. To release it: sudo nft delete table inet " + zharpexporter.IsolateTable)
	}
	if os.Getenv("ZHARP_ACTIONS") != "" {
		uiWarn("ZHARP_ACTIONS is set in this shell; remove it from the service's environment file too.")
	}
	restartForActions()
	fmt.Println()
}

func actionsStatus() {
	fmt.Println()
	if runtime.GOOS != "linux" {
		uiInfo("Actions run on Linux, Windows and macOS servers: off on this machine.")
		fmt.Println()
		return
	}
	_, marker := os.Stat(zharpexporter.ActionsMarker)
	_, sudoers := os.Stat(zharpexporter.ActionsSudoers)
	if marker == nil {
		uiOK("Actions: allowed on this server (" + zharpexporter.ActionsMarker + ")")
	} else {
		uiInfo("Actions: not allowed on this server (sudo zharp-collector actions enable)")
	}
	if sudoers == nil {
		uiOK("Root actions: sudoers entry in place")
	} else {
		uiInfo("Root actions: no sudoers entry")
	}
	uiInfo("Custom actions file: " + zharpexporter.ActionsFile)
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
	if _, err := user.Lookup(zharpexporter.ActionsUser); err == nil {
		uiOK("Custom actions user: " + zharpexporter.ActionsUser)
	} else {
		uiWarn("Custom actions user " + zharpexporter.ActionsUser + " is missing (sudo zharp-collector actions enable)")
	}
	if _, err := os.Stat("/var/run/docker.sock"); err == nil {
		uiDimMsg("Docker socket: found")
	} else {
		uiDimMsg("Docker socket: not found (container actions will fail)")
	}
	if _, err := os.Stat("/run/systemd/system"); err == nil {
		uiDimMsg("systemd: found")
	} else {
		uiDimMsg("systemd: not found (service actions will fail)")
	}
	fmt.Println()
}

// actionsPublicKeyRe finds actions_public_key in the collector's config.
var actionsPublicKeyRe = regexp.MustCompile(`(?m)^\s*actions_public_key:\s*["']?([^"'#\s]*)`)

// signingKeySource says where the agent's signing key comes from: its config, the build, or
// nowhere ("").
func signingKeySource() string {
	if data, err := os.ReadFile(installConfigFile()); err == nil {
		if m := actionsPublicKeyRe.FindStringSubmatch(string(data)); m != nil && m[1] != "" {
			if strings.HasPrefix(m[1], "${") {
				return "from the environment variable named in " + installConfigFile()
			}
			return "set in " + installConfigFile() + " (replaces the built-in key)"
		}
	}
	if strings.TrimSpace(zharpexporter.ZharpActionsPublicKeys) != "" {
		return "built into this agent (Zharp Cloud)"
	}
	return ""
}

// prepareActionsLogDir makes /var/log/zharp for the service's user: the agent appends to
// actions.log there, and only root and that user can read it.
func prepareActionsLogDir() error {
	dir := filepath.Dir(zharpexporter.DefaultActionsLogFile)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	u, err := user.Lookup(serviceUser)
	if err != nil {
		return fmt.Errorf("user %s: %w", serviceUser, err)
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	if err := os.Chown(dir, uid, gid); err != nil {
		return err
	}
	_ = os.Chmod(dir, 0o750)
	for _, f := range []string{zharpexporter.DefaultActionsLogFile, zharpexporter.DefaultActionsLogFile + ".1"} {
		if _, err := os.Stat(f); err == nil {
			_ = os.Chown(f, uid, gid)
		}
	}
	return nil
}

func restartForActions() {
	if err := svcRestart(); err != nil {
		hint := "sudo zharp-collector restart"
		if runtime.GOOS == "windows" {
			hint = "Restart-Service " + zharpexporter.WindowsServiceName
		}
		uiWarn("Couldn't restart the service (" + err.Error() + "); run: " + hint)
		return
	}
	uiOK("Service restarted.")
}

func writeRootFile(path, content string, mode os.FileMode) {
	tmp := path + ".new"
	if err := os.WriteFile(tmp, []byte(content), mode); err != nil {
		fatalf("write %s: %v", path, err)
	}
	_ = os.Chown(tmp, 0, 0)
	_ = os.Chmod(tmp, mode)
	if err := os.Rename(tmp, path); err != nil {
		fatalf("write %s: %v", path, err)
	}
}

func fatalf(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "  [!] "+format+"\n", a...)
	os.Exit(1)
}

// buildSudoers lets the agent's user run exactly the root actions' commands. nft takes its
// arguments as one script (";" separates commands), so no nft line has a wildcard: the dynamic
// ones (block-ips, custom run_as: root) go through this binary, which validates as root.
func buildSudoers(nft, self string) string {
	u := serviceUser
	return "# Written by `zharp-collector actions enable`; removed by `zharp-collector actions disable`.\n" +
		"# Lets the Zharp agent's user run only these commands as root, for Zharp's root actions\n" +
		"# (Block IPs, Isolate server, Release from isolation, run_as: root custom actions).\n" +
		"# The zharp-collector helpers re-check as root that actions are on and only run validated\n" +
		"# addresses or a run_as: root entry of the root-owned " + zharpexporter.ActionsFile + ".\n" +
		"Defaults:" + u + " !requiretty\n" +
		u + " ALL=(root) NOPASSWD: " + nft + " -f " + zharpexporter.IsolateFile + "\n" +
		u + " ALL=(root) NOPASSWD: " + nft + " delete table inet " + zharpexporter.IsolateTable + "\n" +
		u + " ALL=(root) NOPASSWD: " + self + " actions root-block *\n" +
		u + " ALL=(root) NOPASSWD: " + self + " actions root-run *\n" +
		u + " ALL=(root) NOPASSWD: " + self + " actions root-service *\n" +
		u + " ALL=(root) NOPASSWD: " + self + " actions root-reboot\n"
}

// ensureActionsUser creates the zharp-actions user custom actions run as by default: a system
// account with no shell, no home directory and no groups but its own.
func ensureActionsUser() error {
	if _, err := user.Lookup(zharpexporter.ActionsUser); err == nil {
		return nil
	}
	shell := "/usr/sbin/nologin"
	if _, err := os.Stat(shell); err != nil {
		shell = "/sbin/nologin"
	}
	out, err := exec.Command("useradd", "--system", "--no-create-home", "--home-dir", "/nonexistent", "--shell", shell, zharpexporter.ActionsUser).CombinedOutput()
	if err != nil {
		return fmt.Errorf("useradd: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

// ensureServerKey makes this server's key pair if there is none, owned by the agent's user (0600).
// Returns the key's id (never the key).
func ensureServerKey() (string, bool, error) {
	if err := prepareStateDir(); err != nil {
		return "", false, err
	}
	id, created, err := zharpexporter.AgentKeyID(zharpexporter.DefaultActionsKeyFile)
	if err != nil {
		return "", false, err
	}
	u, err := user.Lookup(serviceUser)
	if err != nil {
		return "", false, fmt.Errorf("user %s: %w", serviceUser, err)
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	if err := os.Chown(zharpexporter.DefaultActionsKeyFile, uid, gid); err != nil {
		return "", false, err
	}
	_ = os.Chmod(zharpexporter.DefaultActionsKeyFile, 0o600)
	return id, created, nil
}

// writeSudoers checks the file with visudo before putting it in place: a broken file in
// sudoers.d can stop sudo working for everyone.
func writeSudoers(content string) error {
	visudo, err := exec.LookPath("visudo")
	if err != nil {
		return fmt.Errorf("visudo not found (is sudo installed?)")
	}
	dir := filepath.Dir(zharpexporter.ActionsSudoers)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	// Checked in /etc/zharp: sudo reads every file in sudoers.d without a dot in its name, so
	// a half-written candidate must not sit there.
	tmp := filepath.Join(zharpexporter.ActionsDir, "sudoers.check")
	if err := os.WriteFile(tmp, []byte(content), 0o440); err != nil {
		return err
	}
	defer os.Remove(tmp)
	if out, err := exec.Command(visudo, "-cf", tmp).CombinedOutput(); err != nil {
		return fmt.Errorf("visudo rejected it: %s", strings.TrimSpace(string(out)))
	}
	staged := zharpexporter.ActionsSudoers + ".new" // has a dot: sudo ignores it until renamed
	if err := os.WriteFile(staged, []byte(content), 0o440); err != nil {
		return err
	}
	_ = os.Chown(staged, 0, 0)
	_ = os.Chmod(staged, 0o440)
	return os.Rename(staged, zharpexporter.ActionsSudoers)
}

// zharpAddresses resolves the hosts in the collector's config (the Zharp API and OTLP ingest),
// plus Zharp Cloud's API, so an isolated server can still report and be released.
func zharpAddresses() (hosts []string, ips []string) {
	set := map[string]bool{"api.zharp.io": true}
	if data, err := os.ReadFile(installConfigFile()); err == nil {
		for _, h := range configHosts(string(data)) {
			set[h] = true
		}
	}
	seen := map[string]bool{}
	for h := range set {
		hosts = append(hosts, h)
		if ip := net.ParseIP(h); ip != nil {
			if !seen[ip.String()] {
				seen[ip.String()] = true
				ips = append(ips, ip.String())
			}
			continue
		}
		addrs, err := net.LookupIP(h)
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if !a.IsLoopback() && !seen[a.String()] {
				seen[a.String()] = true
				ips = append(ips, a.String())
			}
		}
	}
	sort.Strings(hosts)
	sort.Strings(ips)
	return hosts, ips
}

var configURLRe = regexp.MustCompile(`https?://[^\s"'<>]+`)

// configHosts are the hosts of the http(s) URLs in the collector config (the endpoints).
func configHosts(config string) []string {
	var out []string
	for _, m := range configURLRe.FindAllString(config, -1) {
		u, err := url.Parse(m)
		if err != nil || u.Hostname() == "" || strings.Contains(u.Hostname(), "$") {
			continue
		}
		h := u.Hostname()
		if h == "localhost" || h == "127.0.0.1" || h == "0.0.0.0" || h == "::1" {
			continue
		}
		out = append(out, h)
	}
	return out
}

// sshPorts are the ports sshd listens on (Port lines in sshd_config), 22 when none are set.
func sshPorts() []int {
	var ports []int
	if data, err := os.ReadFile("/etc/ssh/sshd_config"); err == nil {
		ports = parseSSHPorts(string(data))
	}
	if len(ports) == 0 {
		ports = []int{22}
	}
	return ports
}

func parseSSHPorts(cfg string) []int {
	var ports []int
	seen := map[int]bool{}
	for _, line := range strings.Split(cfg, "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 && strings.EqualFold(f[0], "Port") {
			if p, err := strconv.Atoi(f[1]); err == nil && p > 0 && p < 65536 && !seen[p] {
				seen[p] = true
				ports = append(ports, p)
			}
		}
	}
	return ports
}

// buildIsolateNft is the ruleset the "Isolate server" action loads. Conservative on purpose:
// it keeps the ways back in (SSH, Zharp) and drops everything else, existing connections
// included, so an attacker's open session is cut too.
func buildIsolateNft(hosts, ips []string, ssh []int) string {
	var v4, v6 []string
	for _, ip := range ips {
		if p := net.ParseIP(ip); p != nil && p.To4() != nil {
			v4 = append(v4, p.To4().String())
		} else if p != nil {
			v6 = append(v6, p.String())
		}
	}
	portList := make([]string, len(ssh))
	for i, p := range ssh {
		portList[i] = strconv.Itoa(p)
	}
	ports := "{ " + strings.Join(portList, ", ") + " }"

	var b strings.Builder
	b.WriteString("# Written by `zharp-collector actions enable` (run it again to refresh Zharp's addresses).\n")
	b.WriteString("# Loaded by the \"Isolate server\" action:          nft -f " + zharpexporter.IsolateFile + "\n")
	b.WriteString("# Removed by \"Release from isolation\" (or by hand): nft delete table inet " + zharpexporter.IsolateTable + "\n")
	b.WriteString("#\n")
	b.WriteString("# While loaded this server keeps only:\n")
	b.WriteString("#   - loopback traffic\n")
	b.WriteString("#   - SSH in on port(s) " + strings.Join(portList, ", ") + " (open sessions stay up)\n")
	b.WriteString("#   - DNS and DHCP out, and their answers, so the agent can find Zharp and the address lease holds\n")
	b.WriteString("#   - IPv6 neighbour discovery\n")
	b.WriteString("#   - connections out to Zharp (" + strings.Join(hosts, ", ") + "), so the agent keeps reporting and can be released\n")
	b.WriteString("# Everything else in, out and forwarded (containers included) is dropped, connections already open too.\n")
	if len(ips) == 0 {
		b.WriteString("#\n# Zharp's addresses couldn't be resolved when this was written: while isolated the agent can't report.\n")
	}
	b.WriteString("\n# Declare, delete and re-create: loading this twice leaves one copy.\n")
	b.WriteString("table inet " + zharpexporter.IsolateTable + "\n")
	b.WriteString("delete table inet " + zharpexporter.IsolateTable + "\n\n")
	b.WriteString("table inet " + zharpexporter.IsolateTable + " {\n")
	b.WriteString("\tchain input {\n")
	b.WriteString("\t\ttype filter hook input priority -100; policy drop;\n")
	b.WriteString("\t\tiif \"lo\" accept\n")
	b.WriteString("\t\ttcp dport " + ports + " accept\n")
	if len(v4) > 0 {
		b.WriteString("\t\tip saddr { " + strings.Join(v4, ", ") + " } ct state established,related accept\n")
	}
	if len(v6) > 0 {
		b.WriteString("\t\tip6 saddr { " + strings.Join(v6, ", ") + " } ct state established,related accept\n")
	}
	b.WriteString("\t\tmeta l4proto { tcp, udp } th sport 53 ct state established accept\n")
	b.WriteString("\t\tudp sport 67 udp dport 68 accept\n")
	b.WriteString("\t\tudp sport 547 udp dport 546 accept\n")
	b.WriteString("\t\ticmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert } accept\n")
	b.WriteString("\t}\n\n")
	b.WriteString("\tchain output {\n")
	b.WriteString("\t\ttype filter hook output priority -100; policy drop;\n")
	b.WriteString("\t\toif \"lo\" accept\n")
	b.WriteString("\t\ttcp sport " + ports + " ct state established accept\n")
	if len(v4) > 0 {
		b.WriteString("\t\tip daddr { " + strings.Join(v4, ", ") + " } accept\n")
	}
	if len(v6) > 0 {
		b.WriteString("\t\tip6 daddr { " + strings.Join(v6, ", ") + " } accept\n")
	}
	b.WriteString("\t\tmeta l4proto { tcp, udp } th dport 53 accept\n")
	b.WriteString("\t\tudp sport 68 udp dport 67 accept\n")
	b.WriteString("\t\tudp sport 546 udp dport 547 accept\n")
	b.WriteString("\t\ticmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit } accept\n")
	b.WriteString("\t}\n\n")
	b.WriteString("\tchain forward {\n")
	b.WriteString("\t\ttype filter hook forward priority -100; policy drop;\n")
	b.WriteString("\t}\n")
	b.WriteString("}\n")
	return b.String()
}

// blockNft is the table the "Block IPs" action adds to. Loaded on first use (and again after a
// reboot, when the sets start empty: blocks don't outlive a restart of the firewall).
const blockNft = `# Written by ` + "`zharp-collector actions enable`" + `. The "Block IPs" action adds addresses to these
# sets; this file is loaded first when the table isn't there yet. See what's blocked:
#   sudo nft list table inet zharp
# Blocks last 24 hours unless the run says otherwise ("until removed" has no timeout).
# Unblock one:  sudo nft delete element inet zharp deny { 203.0.113.7 }
# Unblock all:  sudo nft delete table inet zharp
# Blocks don't survive a reboot.
table inet zharp {
	set deny {
		type ipv4_addr; flags interval, timeout;
	}
	set deny6 {
		type ipv6_addr; flags interval, timeout;
	}
	chain input {
		type filter hook input priority -100; policy accept;
		ip saddr @deny drop
		ip6 saddr @deny6 drop
	}
	chain forward {
		type filter hook forward priority -100; policy accept;
		ip saddr @deny drop
		ip6 saddr @deny6 drop
	}
}
`
