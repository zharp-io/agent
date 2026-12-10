//go:build linux

package zharpexporter

import (
	"context"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

// collectPosture reads the server's security posture. Every step is read-only and on its own: one
// that can't run (no permission, tool missing) leaves its part empty instead of failing the report.
// In a container (HOST_ETC=/hostfs/etc) everything is read from the host's file system, never the
// agent image's own: what can't be read from the host is reported unknown.
func collectPosture(ctx context.Context) posture {
	return collectPostureAt(ctx, hostRootFrom(os.Getenv("HOST_ETC")))
}

func collectPostureAt(ctx context.Context, root string) posture {
	p := posture{Listening: []listeningPort{}, RootProcesses: []string{}, Processes: []string{}, Raw: []string{}, Updates: updatesPosture{Packages: []string{}}}
	p.OS = osNameAt(root)
	if p.OS == "" {
		p.OS = "Linux"
	}

	procs := processesByInode(root + "/proc")
	// In a container, PID 1's network namespace is the host's (the deploy files share the host's
	// PIDs); /proc/net would be the container's own.
	netDir := "/proc/net"
	if root != "" {
		netDir = root + "/proc/1/net"
	}
	for _, file := range []struct {
		path string
		v6   bool
	}{{netDir + "/tcp", false}, {netDir + "/tcp6", true}} {
		f, err := os.Open(file.path)
		if err != nil {
			continue
		}
		for _, l := range parseProcNet(f, file.v6) {
			lp := listeningPort{Port: l.Port, Address: l.Address}
			if pr, ok := procs.byInode[l.Inode]; ok {
				lp.Process, lp.Root = pr.name, pr.uid == 0
			}
			p.Listening = append(p.Listening, lp)
		}
		f.Close()
	}
	p.Processes = sortedUnique(procs.names, 400)
	p.RootProcesses = sortedUnique(procs.rootNames, 30)

	// SSH: present but unread (no permission) shows as unknown.
	if ssh, raw, ok := sshAt(root); ok {
		p.SSH = ssh
		p.Raw = append(p.Raw, raw...)
	} else if root != "" {
		p.SSH.Present = sshdInstalledAt(root)
	} else if _, err := exec.LookPath("sshd"); err == nil {
		p.SSH.Present = true
	}

	if root == "" {
		p.Updates = pendingUpdates(ctx)
		p.Firewall = firewallState(ctx)
	} else {
		p.Updates = pendingUpdatesFromHostFiles(root)
		p.Firewall = firewallFromHostFiles(root)
	}
	if p.Firewall.Tool != "" && p.Firewall.Active != nil {
		state := "inactive"
		if *p.Firewall.Active {
			state = "active"
		}
		p.Raw = append(p.Raw, p.Firewall.Tool+" "+state)
	}
	return p
}

type procInfo struct {
	name string
	uid  int
}

type procTable struct {
	byInode   map[string]procInfo
	names     []string
	rootNames []string
}

// processesByInode walks /proc: each process's name and uid, and which socket inodes it holds. The
// agent's own user can't read other users' fd folders; those sockets just have no process name.
func processesByInode(procDir string) procTable {
	t := procTable{byInode: map[string]procInfo{}}
	entries, err := os.ReadDir(procDir)
	if err != nil {
		return t
	}
	for _, e := range entries {
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		dir := procDir + "/" + e.Name()
		comm, err := os.ReadFile(dir + "/comm")
		if err != nil {
			continue
		}
		name := strings.TrimSpace(string(comm))
		uid := -1
		if status, err := os.ReadFile(dir + "/status"); err == nil {
			for _, line := range strings.Split(string(status), "\n") {
				if strings.HasPrefix(line, "Uid:") {
					if f := strings.Fields(line); len(f) > 1 {
						uid, _ = strconv.Atoi(f[1])
					}
					break
				}
			}
		}
		// Kernel threads have no command line; they're not processes anyone started.
		if cmdline, _ := os.ReadFile(dir + "/cmdline"); len(cmdline) == 0 {
			continue
		}
		t.names = append(t.names, name)
		if uid == 0 && !systemProcess.MatchString(name) {
			t.rootNames = append(t.rootNames, name)
		}
		fds, err := os.ReadDir(dir + "/fd")
		if err != nil {
			continue
		}
		for _, fd := range fds {
			link, err := os.Readlink(dir + "/fd/" + fd.Name())
			if err != nil || !strings.HasPrefix(link, "socket:[") {
				continue
			}
			t.byInode[strings.TrimSuffix(strings.TrimPrefix(link, "socket:["), "]")] = procInfo{name: name, uid: uid}
		}
	}
	return t
}

func run(ctx context.Context, name string, args ...string) (string, error) {
	out, err := exec.CommandContext(ctx, name, args...).Output()
	return string(out), err
}

// pendingUpdatesFromHostFiles: in a container the image's package manager isn't the host's, so only
// the host's own summary file is read (Ubuntu writes it); otherwise updates are unknown.
func pendingUpdatesFromHostFiles(root string) updatesPosture {
	u := updatesPosture{Packages: []string{}}
	if b, err := os.ReadFile(root + "/var/lib/update-notifier/updates-available"); err == nil {
		if sec, total, ok := parseUpdateNotifier(string(b)); ok {
			u.Security, u.Total, u.Tool = &sec, &total, "apt"
			return u
		}
	}
	u.Error = "Pending updates are checked when the agent runs on the server itself, not in a container"
	return u
}

// pendingUpdates asks the package manager what it would upgrade, without upgrading anything.
func pendingUpdates(ctx context.Context) updatesPosture {
	u := updatesPosture{Packages: []string{}}
	if b, err := os.ReadFile("/var/lib/update-notifier/updates-available"); err == nil {
		if sec, total, ok := parseUpdateNotifier(string(b)); ok {
			u.Security, u.Total, u.Tool = &sec, &total, "apt"
		}
	}
	if _, err := exec.LookPath("apt-get"); err == nil {
		// -s simulates: nothing is downloaded or installed, and it runs without root.
		if out, err := run(ctx, "apt-get", "-s", "-o", "Debug::NoLocking=1", "upgrade"); err == nil {
			sec, total, pkgs := parseAptSimulate(out)
			u.Security, u.Total, u.Packages, u.Tool = &sec, &total, pkgs, "apt"
		} else if u.Tool == "" {
			u.Tool, u.Error = "apt", "apt-get -s upgrade failed"
		}
		return u
	}
	for _, tool := range []string{"dnf", "yum"} {
		if _, err := exec.LookPath(tool); err != nil {
			continue
		}
		out, err := run(ctx, tool, "-q", "updateinfo", "list", "--security")
		if err != nil {
			u.Tool, u.Error = tool, tool+" updateinfo failed"
			return u
		}
		sec, pkgs := parseDnfSecurity(out)
		u.Security, u.Packages, u.Tool = &sec, pkgs, tool
		return u
	}
	return u
}

// firewallState: ufw's config file, then firewalld and nftables through systemd.
func firewallState(ctx context.Context) firewallPosture {
	if fw, ok := ufwAt(""); ok {
		return fw
	}
	for _, unit := range []string{"firewalld", "nftables", "iptables"} {
		out, _ := run(ctx, "systemctl", "is-active", unit)
		state := strings.TrimSpace(out)
		if state == "active" {
			on := true
			return firewallPosture{Tool: unit, Active: &on}
		}
	}
	off := false
	if _, err := exec.LookPath("ufw"); err == nil {
		return firewallPosture{Tool: "ufw", Active: &off}
	}
	return firewallPosture{Active: &off}
}
