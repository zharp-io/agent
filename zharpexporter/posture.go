package zharpexporter

// Security posture: what this server looks like from a security point of view, sent to Zharp's
// Security · Servers tab every hour, and within a minute when someone presses Scan now. Read-only:
// listening sockets, sshd_config, the package manager's list of pending updates (simulated, never
// installed), whether a firewall is on, and process names. Nothing here changes the server.

import (
	"bufio"
	"context"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"go.uber.org/zap"
)

const (
	postureEvery    = time.Hour
	postureDueEvery = time.Minute
	// One collection may run commands (apt-get -s); never let it hang the agent.
	postureTimeout = 2 * time.Minute
)

type listeningPort struct {
	Port    int    `json:"port"`
	Address string `json:"address"`
	Process string `json:"process,omitempty"`
	Root    bool   `json:"root"`
}

type sshPosture struct {
	Present         bool    `json:"present"`
	PasswordAuth    *bool   `json:"passwordAuth"`
	PermitRootLogin *string `json:"permitRootLogin"`
	Port            *int    `json:"port"`
}

type updatesPosture struct {
	Security *int     `json:"security"`
	Total    *int     `json:"total"`
	Packages []string `json:"packages"`
	Tool     string   `json:"tool,omitempty"`
	Error    string   `json:"error,omitempty"`
}

type firewallPosture struct {
	Tool   string `json:"tool,omitempty"`
	Active *bool  `json:"active"`
}

type posture struct {
	OS            string          `json:"os,omitempty"`
	AgentVersion  string          `json:"agentVersion"`
	Listening     []listeningPort `json:"listening"`
	SSH           sshPosture      `json:"ssh"`
	Updates       updatesPosture  `json:"updates"`
	Firewall      firewallPosture `json:"firewall"`
	RootProcesses []string        `json:"rootProcesses"`
	Processes     []string        `json:"processes"`
	Raw           []string        `json:"raw"`
}

// postureReporter decides when to collect and send. collect is the platform's collector.
type postureReporter struct {
	logger  *zap.Logger
	host    string
	collect func(ctx context.Context) posture

	mu       sync.Mutex
	running  bool
	lastSent time.Time
	lastAsk  time.Time
}

func newPostureReporter(logger *zap.Logger, hostname string) *postureReporter {
	return &postureReporter{logger: logger, host: hostname, collect: collectPosture}
}

type poster func(ctx context.Context, path string, payload any, into any, what string) error

// tick is called from the checks loop: sends hourly, and asks once a minute whether Scan now wants
// a fresh report. Collection runs in the background so the checks loop never waits on it.
func (p *postureReporter) tick(ctx context.Context, post poster) {
	now := time.Now()
	p.mu.Lock()
	if p.running {
		p.mu.Unlock()
		return
	}
	due := p.lastSent.IsZero() || now.Sub(p.lastSent) >= postureEvery
	ask := !due && now.Sub(p.lastAsk) >= postureDueEvery
	if ask {
		p.lastAsk = now
	}
	p.mu.Unlock()

	if ask {
		var reply struct {
			Data struct {
				Due bool `json:"due"`
			} `json:"data"`
		}
		if err := post(ctx, "/agent/posture/due", map[string]any{"hostname": p.host}, &reply, "posture due"); err == nil && reply.Data.Due {
			due = true
		}
	}
	if !due {
		return
	}
	p.mu.Lock()
	p.running = true
	p.lastSent = now
	p.mu.Unlock()
	go func() {
		defer func() {
			p.mu.Lock()
			p.running = false
			p.mu.Unlock()
		}()
		cctx, cancel := context.WithTimeout(ctx, postureTimeout)
		defer cancel()
		report := p.collect(cctx)
		report.AgentVersion = AgentVersion
		if err := post(cctx, "/agent/posture", map[string]any{"hostname": p.host, "posture": report}, nil, "security posture"); err != nil {
			p.logger.Debug("security posture not sent", zap.Error(err))
		}
	}()
}

/* ── The host's files (platform-neutral, tested) ───────────────────────────────────────────── */

// hostRootFrom is where the host's file system is when the agent runs in a container. The Docker,
// Swarm and Kubernetes deploy files mount the host at /hostfs and set HOST_ETC=/hostfs/etc, which
// OS detection already reads, so the root is HOST_ETC's parent. Natively (HOST_ETC unset or /etc)
// it's "" and files are read where they are.
func hostRootFrom(hostEtc string) string {
	etc := strings.TrimSpace(hostEtc)
	if etc == "" {
		return ""
	}
	etc = path.Clean(etc)
	if etc == "/etc" || path.Base(etc) != "etc" {
		return ""
	}
	if root := path.Dir(etc); root != "/" && root != "." {
		return root
	}
	return ""
}

func exists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// osNameAt reads PRETTY_NAME from the host's os-release; "" when it can't be read.
func osNameAt(root string) string {
	for _, f := range []string{root + "/etc/os-release", root + "/usr/lib/os-release"} {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(line, "PRETTY_NAME=") {
				return strings.Trim(strings.TrimSpace(strings.TrimPrefix(line, "PRETTY_NAME=")), `"`)
			}
		}
		return "Linux"
	}
	return ""
}

// sshAt reads the host's sshd_config and its drop-ins. read is false when there's no config to read.
func sshAt(root string) (s sshPosture, raw []string, read bool) {
	b, err := os.ReadFile(root + "/etc/ssh/sshd_config")
	if err != nil {
		return s, nil, false
	}
	s.Present = true
	text := string(b)
	// Drop-ins (Ubuntu 22.04+) come first, as sshd reads them through Include.
	if files, _ := filepath.Glob(root + "/etc/ssh/sshd_config.d/*.conf"); len(files) > 0 {
		sort.Strings(files)
		var parts []string
		for _, f := range files {
			if d, err := os.ReadFile(f); err == nil {
				parts = append(parts, string(d))
			}
		}
		text = strings.Join(parts, "\n") + "\n" + text
	}
	pa, permitRoot, port, raw := parseSSHDConfig(text)
	if pa == nil {
		yes := true // sshd's default
		pa = &yes
	}
	s.PasswordAuth, s.PermitRootLogin, s.Port = pa, permitRoot, port
	return s, raw, true
}

// sshdInstalledAt: the host has an SSH server binary, though its config couldn't be read.
func sshdInstalledAt(root string) bool {
	return exists(root+"/usr/sbin/sshd") || exists(root+"/usr/bin/sshd") || exists(root+"/sbin/sshd")
}

// ufwAt reads ufw's own config file: the one firewall whose state is in a file.
func ufwAt(root string) (firewallPosture, bool) {
	b, err := os.ReadFile(root + "/etc/ufw/ufw.conf")
	if err != nil {
		return firewallPosture{}, false
	}
	on := strings.Contains(strings.ToLower(string(b)), "enabled=yes")
	return firewallPosture{Tool: "ufw", Active: &on}, true
}

// firewallFromHostFiles is the firewall as far as the host's files tell, for an agent in a
// container (it can't ask the host's systemd): ufw's config, else a firewall service enabled to
// start at boot. Unknown (Active nil) when the host's /etc can't be read at all.
func firewallFromHostFiles(root string) firewallPosture {
	if fw, ok := ufwAt(root); ok {
		return fw
	}
	if !exists(root + "/etc") {
		return firewallPosture{}
	}
	for _, unit := range []string{"firewalld", "nftables", "iptables", "netfilter-persistent"} {
		if wants, _ := filepath.Glob(root + "/etc/systemd/system/*.wants/" + unit + ".service"); len(wants) > 0 {
			on := true
			return firewallPosture{Tool: unit, Active: &on}
		}
	}
	off := false
	return firewallPosture{Active: &off}
}

/* ── Parsers (platform-neutral, tested) ─────────────────────────────────────────────────────── */

// parseSSHDConfig reads the settings that matter from sshd_config text. The first value wins, as
// in sshd itself; Match blocks are ignored.
func parseSSHDConfig(text string) (passwordAuth *bool, permitRoot *string, port *int, raw []string) {
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		key, val := strings.ToLower(fields[0]), fields[1]
		if key == "match" {
			break
		}
		switch key {
		case "passwordauthentication":
			if passwordAuth == nil {
				b := strings.EqualFold(val, "yes")
				passwordAuth = &b
				raw = append(raw, "sshd "+line)
			}
		case "permitrootlogin":
			if permitRoot == nil {
				v := strings.ToLower(val)
				permitRoot = &v
				raw = append(raw, "sshd "+line)
			}
		case "port":
			if port == nil {
				if n, err := strconv.Atoi(val); err == nil {
					port = &n
				}
			}
		}
	}
	return
}

var aptInst = regexp.MustCompile(`^Inst (\S+) .*\(([^)]*)\)`)

// parseAptSimulate reads `apt-get -s upgrade` output: every Inst line is an update, ones from a
// -security pocket are security updates.
func parseAptSimulate(text string) (security, total int, packages []string) {
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		m := aptInst.FindStringSubmatch(sc.Text())
		if m == nil {
			continue
		}
		total++
		if strings.Contains(m[2], "-security") || strings.Contains(strings.ToLower(m[2]), "security") {
			security++
			if len(packages) < 50 {
				packages = append(packages, m[1])
			}
		}
	}
	return
}

// parseDnfSecurity reads `dnf updateinfo list --security` (or yum's): one advisory line per package.
func parseDnfSecurity(text string) (security int, packages []string) {
	seen := map[string]bool{}
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 3 || !strings.Contains(strings.ToLower(f[1]), "sec") {
			continue
		}
		name := f[2]
		if seen[name] {
			continue
		}
		seen[name] = true
		security++
		if len(packages) < 50 {
			packages = append(packages, name)
		}
	}
	return
}

// parseUpdateNotifier reads /var/lib/update-notifier/updates-available ("12 updates can be applied
// immediately. 5 of these updates are standard security updates.").
var unTotal = regexp.MustCompile(`(\d+) (?:updates?|packages?) can be (?:applied|updated)`)
var unSec = regexp.MustCompile(`(\d+) (?:of these )?updates? (?:is a|are) (?:standard )?security updates?`)

func parseUpdateNotifier(text string) (security, total int, ok bool) {
	if m := unTotal.FindStringSubmatch(text); m != nil {
		total, _ = strconv.Atoi(m[1])
		ok = true
	}
	if m := unSec.FindStringSubmatch(text); m != nil {
		security, _ = strconv.Atoi(m[1])
		ok = true
	}
	return
}

// parseProcNet reads /proc/net/tcp or tcp6: listening sockets (state 0A) with their inode.
func parseProcNet(r io.Reader, v6 bool) (out []struct {
	Port    int
	Address string
	Inode   string
}) {
	sc := bufio.NewScanner(r)
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		f := strings.Fields(sc.Text())
		if len(f) < 10 || f[3] != "0A" {
			continue
		}
		local := strings.Split(f[1], ":")
		if len(local) != 2 {
			continue
		}
		port, err := strconv.ParseInt(local[1], 16, 32)
		if err != nil {
			continue
		}
		out = append(out, struct {
			Port    int
			Address string
			Inode   string
		}{int(port), hexAddress(local[0], v6), f[9]})
	}
	return
}

func hexAddress(h string, v6 bool) string {
	if !v6 {
		if len(h) != 8 {
			return h
		}
		b := make([]string, 4)
		for i := 0; i < 4; i++ {
			n, _ := strconv.ParseUint(h[(3-i)*2:(3-i)*2+2], 16, 8)
			b[i] = strconv.Itoa(int(n))
		}
		return strings.Join(b, ".")
	}
	switch strings.ToUpper(h) {
	case "00000000000000000000000000000000":
		return "::"
	case "00000000000000000000000001000000":
		return "::1"
	}
	if strings.HasPrefix(strings.ToUpper(h), "0000000000000000FFFF0000") && len(h) == 32 {
		return hexAddress(h[24:], false)
	}
	return "v6"
}

// systemProcess: root processes that are expected (not reported).
var systemProcess = regexp.MustCompile(`^(systemd.*|sshd|init|kthreadd|kworker.*|ksoftirqd.*|migration.*|rcu_.*|cron|crond|rsyslogd|journald|dockerd|containerd.*|udevd|systemd-.*|agetty|login|polkitd|snapd|multipathd|irqbalance|atd|chronyd|ntpd|dbus-daemon|accounts-daemon|networkd-dispat|unattended-upgr|thermald|lvmetad|iscsid|auditd|firewalld|NetworkManager|ModemManager|wpa_supplicant|kubelet|containerd-shim.*|tuned|udisksd|upowerd|packagekitd|cupsd|avahi-daemon|bash|sh|sudo|su|zharp.*|otelcol.*|fail2ban-server|master|nginx|apache2|httpd|haproxy)$`)

func sortedUnique(in []string, max int) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	sort.Strings(out)
	if len(out) > max {
		out = out[:max]
	}
	return out
}
