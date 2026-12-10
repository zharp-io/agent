package zharpexporter

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"go.uber.org/zap"
)

func TestParseSSHDConfig(t *testing.T) {
	pa, root, port, raw := parseSSHDConfig(`
# comment
Port 2222
PasswordAuthentication yes
PermitRootLogin yes
PasswordAuthentication no
Match User git
  PasswordAuthentication no
`)
	if pa == nil || !*pa {
		t.Fatalf("first PasswordAuthentication wins, got %v", pa)
	}
	if root == nil || *root != "yes" {
		t.Fatalf("PermitRootLogin = %v", root)
	}
	if port == nil || *port != 2222 {
		t.Fatalf("Port = %v", port)
	}
	if len(raw) != 2 {
		t.Fatalf("raw = %v", raw)
	}
}

func TestParseAptSimulate(t *testing.T) {
	out := `Reading package lists...
Inst libssl3 [3.0.2-0ubuntu1.10] (3.0.2-0ubuntu1.12 Ubuntu:22.04/jammy-security [amd64])
Inst curl [7.81.0-1ubuntu1.13] (7.81.0-1ubuntu1.15 Ubuntu:22.04/jammy-updates [amd64])
Conf libssl3 (3.0.2-0ubuntu1.12 Ubuntu:22.04/jammy-security [amd64])`
	sec, total, pkgs := parseAptSimulate(out)
	if sec != 1 || total != 2 || len(pkgs) != 1 || pkgs[0] != "libssl3" {
		t.Fatalf("got %d %d %v", sec, total, pkgs)
	}
}

func TestParseDnfSecurity(t *testing.T) {
	sec, pkgs := parseDnfSecurity("ALSA-2024:1 Important/Sec. openssl-libs-3.0.7-25.el9.x86_64\nALSA-2024:2 bugfix foo-1.0\nALSA-2024:3 Moderate/Sec. openssl-libs-3.0.7-25.el9.x86_64\n")
	if sec != 1 || len(pkgs) != 1 {
		t.Fatalf("got %d %v", sec, pkgs)
	}
}

func TestParseUpdateNotifier(t *testing.T) {
	sec, total, ok := parseUpdateNotifier("\n12 updates can be applied immediately.\n5 of these updates are standard security updates.\n")
	if !ok || sec != 5 || total != 12 {
		t.Fatalf("got %d %d %v", sec, total, ok)
	}
}

func TestParseProcNet(t *testing.T) {
	v4 := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:1538 00000000:0000 0A 00000000:00000000 00:00000000 00000000   999        0 12345 1 0000000000000000 100 0 0 10 0
   1: 0100007F:0CEA 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 222 1 0000000000000000 100 0 0 10 0
   2: 0100007F:0CEB 0100007F:1538 01 00000000:00000000 00:00000000 00000000     0        0 333 1 0000000000000000 100 0 0 10 0`
	got := parseProcNet(strings.NewReader(v4), false)
	if len(got) != 2 || got[0].Port != 5432 || got[0].Address != "0.0.0.0" || got[0].Inode != "12345" || got[1].Address != "127.0.0.1" || got[1].Port != 3306 {
		t.Fatalf("got %+v", got)
	}
	v6 := `  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000000000000:0016 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 444 1 0000000000000000 100 0 0 10 0`
	got6 := parseProcNet(strings.NewReader(v6), true)
	if len(got6) != 1 || got6[0].Address != "::" || got6[0].Port != 22 {
		t.Fatalf("got %+v", got6)
	}
}

func TestPostureReporterSendsThenAsks(t *testing.T) {
	r := newPostureReporter(zap.NewNop(), "web-1")
	r.collect = func(context.Context) posture { return posture{OS: "test"} }
	var mu sync.Mutex
	var paths []string
	done := make(chan struct{}, 4)
	post := func(_ context.Context, path string, payload any, into any, _ string) error {
		mu.Lock()
		paths = append(paths, path)
		mu.Unlock()
		if path == "/agent/posture" {
			done <- struct{}{}
		}
		return nil
	}
	r.tick(context.Background(), post)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("first report not sent")
	}
	// Within the hour: it asks whether a report is wanted (answer: no), and sends nothing.
	time.Sleep(10 * time.Millisecond)
	r.lastAsk = time.Time{}
	r.tick(context.Background(), post)
	mu.Lock()
	defer mu.Unlock()
	if len(paths) != 2 || paths[0] != "/agent/posture" || paths[1] != "/agent/posture/due" {
		t.Fatalf("paths = %v", paths)
	}
}

func TestHostRootFrom(t *testing.T) {
	for in, want := range map[string]string{"": "", "/etc": "", "/hostfs/etc": "/hostfs", "/hostfs/etc/": "/hostfs", " /host/etc ": "/host", "/etc2": "", "/hostfs": ""} {
		if got := hostRootFrom(in); got != want {
			t.Errorf("hostRootFrom(%q) = %q, want %q", in, got, want)
		}
	}
}

func writeHostFile(t *testing.T, root, rel, text string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

// In a container the host's files under /hostfs are read, not the image's.
func TestPostureReadsTheHostRoot(t *testing.T) {
	root := filepath.ToSlash(t.TempDir())
	writeHostFile(t, root, "etc/os-release", "NAME=Ubuntu\nPRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\n")
	writeHostFile(t, root, "etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin yes\n")
	writeHostFile(t, root, "etc/ssh/sshd_config.d/50-cloud.conf", "PasswordAuthentication no\n")
	writeHostFile(t, root, "etc/ufw/ufw.conf", "ENABLED=yes\n")

	if got := osNameAt(root); got != "Ubuntu 24.04.1 LTS" {
		t.Fatalf("os = %q", got)
	}
	ssh, raw, ok := sshAt(root)
	if !ok || !ssh.Present || ssh.PasswordAuth == nil || *ssh.PasswordAuth || ssh.PermitRootLogin == nil || *ssh.PermitRootLogin != "yes" || len(raw) != 2 {
		t.Fatalf("ssh = %+v raw=%v ok=%v", ssh, raw, ok)
	}
	if fw := firewallFromHostFiles(root); fw.Tool != "ufw" || fw.Active == nil || !*fw.Active {
		t.Fatalf("firewall = %+v", fw)
	}
}

func TestPostureHostRootUnknowns(t *testing.T) {
	// Nothing mounted: OS, SSH and firewall are unknown, never the container's own.
	missing := filepath.ToSlash(filepath.Join(t.TempDir(), "nothing"))
	if got := osNameAt(missing); got != "" {
		t.Fatalf("os = %q", got)
	}
	if _, _, ok := sshAt(missing); ok || sshdInstalledAt(missing) {
		t.Fatal("ssh read from a missing root")
	}
	if fw := firewallFromHostFiles(missing); fw.Active != nil {
		t.Fatalf("firewall = %+v, want unknown", fw)
	}

	// The host's /etc is there: firewalld enabled at boot counts as on; nothing enabled is off.
	root := filepath.ToSlash(t.TempDir())
	writeHostFile(t, root, "etc/hostname", "web-1\n")
	if fw := firewallFromHostFiles(root); fw.Active == nil || *fw.Active {
		t.Fatalf("firewall = %+v, want off", fw)
	}
	writeHostFile(t, root, "etc/systemd/system/multi-user.target.wants/firewalld.service", "")
	if fw := firewallFromHostFiles(root); fw.Tool != "firewalld" || fw.Active == nil || !*fw.Active {
		t.Fatalf("firewall = %+v, want firewalld on", fw)
	}
	writeHostFile(t, root, "usr/sbin/sshd", "")
	if !sshdInstalledAt(root) {
		t.Fatal("sshd binary not seen")
	}
}
