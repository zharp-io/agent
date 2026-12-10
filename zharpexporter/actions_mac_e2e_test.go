//go:build darwin && actionse2e

package zharpexporter

// macOS actions end to end, on a real Mac as root: GitHub's macOS runners in CI (the "Actions on
// macOS" job in .github/workflows/ci.yml, which first runs `sudo zharp-collector actions enable`).
// A signed run goes through the runner's every check and does the real thing: a dummy
// LaunchDaemon is restarted, stopped and started with launchctl; 203.0.113.7 is blocked and
// unblocked in pf, with a connection from it dropped while it is; custom actions run as
// zharp-actions and as root, and one that times out is ended with everything it started.
//
//	go test -c -tags actionse2e -o e2e.test . && sudo ./e2e.test -test.run TestMacActionsE2E -test.v

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"
)

const e2eLabel = "io.zharp.e2e.dummy"

func e2eSh(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := exec.Command(name, args...).CombinedOutput()
	t.Logf("$ %s %s\n%s", name, strings.Join(args, " "), out)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return string(out)
}

func e2eRunner(t *testing.T) *actionRunner {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("runs as root on a Mac (sudo)")
	}
	useMac(t)
	actionsFileTrusted = checkActionsFileTrusted
	if !ActionsEnabled() {
		t.Fatalf("actions aren't on: run sudo zharp-collector actions enable first")
	}
	dir := t.TempDir()
	a := newActionRunner(&Config{
		APIKey: "test-key", ActionsPublicKey: testPubB64(),
		ActionsStateFile: filepath.Join(dir, "state.json"), ActionsLogFile: filepath.Join(dir, "actions.log"),
		ActionsKeyFile: filepath.Join(dir, "actions-key"),
	}, zap.NewExample(), "host-1")
	a.setIdentity(testServerID, testWorkspaceID)
	a.blocks = newBlockList(filepath.Join(dir, "blocked-ips.json"))
	a.metrics = nil
	return a
}

func e2eRun(t *testing.T, a *actionRunner, id int64, action string, params map[string]any) actionResult {
	t.Helper()
	r := a.execute(sr(a, actionRun{RunID: id, ActionID: action, Params: params, QueuedAt: time.Now().UTC().Format(time.RFC3339)}))
	var steps []string
	for _, s := range r.Steps {
		steps = append(steps, s.Text)
	}
	t.Logf("%s %v → %s (exit %v) %s\n  steps: %q\n  output: %q\n  logs: %q", action, params, r.Status, exitOf(r), r.Error, steps, r.Output, r.LogLines)
	return r
}

func exitOf(r actionResult) string {
	if r.ExitCode == nil {
		return "-"
	}
	return fmt.Sprint(*r.ExitCode)
}

func TestMacActionsE2E(t *testing.T) {
	a := e2eRunner(t)
	if l := ids(runnableHere(a.reg.block(true).List, false)); !l["restart-service"] || !l["block-ips"] || !l["reboot-server"] || l["isolate-server"] {
		t.Fatalf("offered: %v", l)
	}
	t.Run("services", func(t *testing.T) { e2eServices(t, a) })
	t.Run("block", func(t *testing.T) { e2eBlock(t, a) })
	t.Run("custom", func(t *testing.T) { e2eCustom(t, a) })
}

func e2eServices(t *testing.T, a *actionRunner) {
	plist := filepath.Join(launchDaemonsDir, e2eLabel+".plist")
	logFile := "/tmp/zharp-e2e-dummy.log"
	body := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key><string>` + e2eLabel + `</string>
	<key>ProgramArguments</key>
	<array><string>/bin/sh</string><string>-c</string><string>echo "dummy up as pid $$"; exec /bin/sleep 86400</string></array>
	<key>RunAtLoad</key><true/>
	<key>KeepAlive</key><true/>
	<key>StandardOutPath</key><string>` + logFile + `</string>
</dict>
</plist>
`
	if err := os.WriteFile(plist, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = exec.Command(launchctlPath, "bootout", "system/"+e2eLabel).Run()
		_ = os.Remove(plist)
	})
	e2eSh(t, launchctlPath, "bootstrap", "system", plist)
	time.Sleep(time.Second)
	pidOf := func() int { return a.macServiceState(context.Background(), e2eLabel).PID }
	first := pidOf()
	if first == 0 {
		t.Fatal("the dummy daemon isn't running")
	}

	var listed *serviceInfo
	for _, s := range a.listServices() {
		if strings.HasPrefix(s.Name, "com.apple.") || s.Name == MacServiceLabel {
			t.Errorf("protected daemon listed: %s", s.Name)
		}
		if s.Name == e2eLabel {
			s := s
			listed = &s
		}
	}
	if listed == nil || listed.Active != "active" || listed.Sub != "running" {
		t.Fatalf("dummy not listed as running: %+v", listed)
	}

	r := e2eRun(t, a, 1, "restart-service", map[string]any{"name": e2eLabel})
	second := pidOf()
	if r.Status != "succeeded" || second == 0 || second == first {
		t.Fatalf("restart: pid %d → %d", first, second)
	}
	if len(r.LogLines) == 0 || !strings.Contains(strings.Join(r.LogLines, "\n"), "dummy up as pid") {
		t.Errorf("no log lines from the restart: %q", r.LogLines)
	}

	r = e2eRun(t, a, 2, "stop-service", map[string]any{"name": e2eLabel})
	if st := a.macServiceState(context.Background(), e2eLabel); r.Status != "succeeded" || st.Loaded {
		t.Fatalf("stop: still %+v", st)
	}
	// KeepAlive doesn't bring it back: it is unloaded, not killed.
	time.Sleep(2 * time.Second)
	if st := a.macServiceState(context.Background(), e2eLabel); st.Loaded {
		t.Fatalf("came back after stop: %+v", st)
	}

	r = e2eRun(t, a, 3, "start-service", map[string]any{"name": e2eLabel})
	if third := pidOf(); r.Status != "succeeded" || third == 0 {
		t.Fatalf("start: pid %d", third)
	}

	// Refused before anything runs.
	for i, c := range []struct{ action, name, want string }{
		{"stop-service", "com.openssh.sshd", "lock everyone out"},
		{"restart-service", "com.apple.cfprefsd.xpc.daemon", "part of macOS"},
		{"restart-service", MacServiceLabel, "agent's own"},
		{"restart-service", "com.example.not-installed", "not one of the services"},
	} {
		if r := e2eRun(t, a, int64(10+i), c.action, map[string]any{"name": c.name}); r.Status != "refused" || !strings.Contains(r.Error, c.want) {
			t.Errorf("%s %s: %s %s", c.action, c.name, r.Status, r.Error)
		}
	}
}

// pfStatus is pf's "Status: Enabled/Disabled".
func pfStatus(t *testing.T) string {
	out, _ := exec.Command(pfctlPath, "-s", "info").CombinedOutput()
	for _, l := range strings.Split(string(out), "\n") {
		if strings.HasPrefix(l, "Status:") {
			return strings.Fields(l)[1]
		}
	}
	return "?"
}

func e2eBlock(t *testing.T, a *actionRunner) {
	const ip = "203.0.113.7"
	before := pfStatus(t)
	t.Logf("pf before: %s", before)
	e2eSh(t, pfctlPath, "-s", "rules")

	// 203.0.113.7 on the loopback: a connection from it to a listener here goes through pf's input
	// rules, so a block shows as a connection that never completes.
	e2eSh(t, "/sbin/ifconfig", "lo0", "alias", ip+"/32")
	t.Cleanup(func() { _ = exec.Command("/sbin/ifconfig", "lo0", "-alias", ip).Run() })
	ln, err := net.Listen("tcp", ip+":0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	connects := func() bool {
		d := net.Dialer{Timeout: 2 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(ip)}}
		c, err := d.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Logf("connect from %s: %v", ip, err)
			return false
		}
		c.Close()
		return true
	}
	if !connects() {
		t.Fatal("can't connect before the block")
	}

	r := e2eRun(t, a, 20, "block-ips", map[string]any{"ips": []any{ip}, "hours": 1})
	if r.Status != "succeeded" {
		t.Fatal("block failed")
	}
	if show := e2eSh(t, pfctlPath, "-a", PfAnchor, "-t", PfTable, "-T", "show"); !strings.Contains(show, ip) {
		t.Fatalf("%s not in the table", ip)
	}
	e2eSh(t, pfctlPath, "-a", PfAnchor, "-s", "rules")
	if pfStatus(t) != "Enabled" {
		t.Fatal("pf is off")
	}
	enforced := !connects()
	if !enforced {
		t.Error("a connection from the blocked address still got through")
	}

	// Expiry: a second address whose block has ended is removed by the sweep.
	const ip2 = "203.0.113.8"
	if r := e2eRun(t, a, 21, "block-ips", map[string]any{"ips": []any{ip2}, "hours": 1}); r.Status != "succeeded" {
		t.Fatal("second block failed")
	}
	m := a.blocks.load()
	past := time.Now().Add(-time.Minute).UTC()
	m[ip2] = blockEntry{Until: &past}
	raw, _ := json.Marshal(m)
	_ = os.WriteFile(a.blocks.file, raw, 0o600)
	a.blocks.lastSweep = time.Time{}
	a.expireBlocks()
	show := e2eSh(t, pfctlPath, "-a", PfAnchor, "-t", PfTable, "-T", "show")
	if strings.Contains(show, ip2) || !strings.Contains(show, ip) {
		t.Fatalf("after expiry: %q", show)
	}

	// pf losing its rules (a reload of pf.conf, a reboot): the sweep puts the block back.
	e2eSh(t, pfctlPath, "-a", PfAnchor, "-F", "all")
	a.blocks.lastSweep = time.Time{}
	a.expireBlocks()
	if show := e2eSh(t, pfctlPath, "-a", PfAnchor, "-t", PfTable, "-T", "show"); !strings.Contains(show, ip) {
		t.Fatalf("not put back: %q", show)
	}

	r = e2eRun(t, a, 22, "unblock-ips", map[string]any{"ips": []any{ip}})
	if r.Status != "succeeded" {
		t.Fatal("unblock failed")
	}
	if show := e2eSh(t, pfctlPath, "-a", PfAnchor, "-t", PfTable, "-T", "show"); strings.Contains(show, ip) {
		t.Fatalf("still blocked: %q", show)
	}
	if enforced && !connects() {
		t.Error("still dropped after the unblock")
	}
	if after := pfStatus(t); after != before {
		t.Errorf("pf was %s before and is %s after the last unblock", before, after)
	}
}

func e2eCustom(t *testing.T, a *actionRunner) {
	survived := "/tmp/zharp-e2e-survived"
	_ = os.Remove(survived)
	yaml := `- id: who
  label: Who runs this
  run: /usr/bin/id -un
- id: who-root
  label: Who runs this as root
  run: /usr/bin/id -un
  run_as: root
- id: env
  label: Environment
  run: /usr/bin/env
- id: slow
  label: Slow
  run: ["/bin/sh", "-c", "(sleep 4; touch ` + survived + `) & sleep 60"]
  timeout: 2s
`
	old, _ := os.ReadFile(ActionsFile)
	t.Cleanup(func() { _ = os.WriteFile(ActionsFile, old, 0o644) })
	if err := os.WriteFile(ActionsFile, []byte(yaml), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.Chown(ActionsFile, 0, 0)
	_ = os.Chmod(ActionsFile, 0o644)
	a.reg.readAt = time.Time{}
	a.reg.reload(time.Now())
	if b := a.reg.block(true); b.Error != nil {
		t.Fatalf("actions.yaml: %s", *b.Error)
	}

	if r := e2eRun(t, a, 30, "who", nil); r.Status != "succeeded" || strings.TrimSpace(r.Output) != ActionsUser {
		t.Errorf("who: %q", r.Output)
	}
	if r := e2eRun(t, a, 31, "who-root", nil); r.Status != "succeeded" || strings.TrimSpace(r.Output) != "root" {
		t.Errorf("who-root: %q", r.Output)
	}
	os.Setenv("ZHARP_API_KEY", "zh_e2e_secret")
	if r := e2eRun(t, a, 32, "env", nil); r.Status != "succeeded" || strings.Contains(r.Output, "zh_e2e_secret") || !strings.Contains(r.Output, "USER="+ActionsUser) {
		t.Errorf("env: %q", r.Output)
	}

	start := time.Now()
	r := e2eRun(t, a, 33, "slow", nil)
	took := time.Since(start)
	if r.Status != "failed" || r.Error != "Timed out after 2 s" || took > 8*time.Second {
		t.Fatalf("slow: %s %q after %s", r.Status, r.Error, took)
	}
	time.Sleep(4 * time.Second)
	if _, err := os.Stat(survived); err == nil {
		t.Error("a process the timed-out action started outlived it")
	}
	if out, _ := exec.Command("/usr/bin/pgrep", "-f", "sleep 60").Output(); len(strings.TrimSpace(string(out))) > 0 {
		t.Errorf("sleep 60 still running: %s", out)
	}

	// actions.yaml anyone could write is ignored.
	_ = os.Chmod(ActionsFile, 0o666)
	a.reg.readAt = time.Time{}
	a.reg.reload(time.Now())
	if b := a.reg.block(true); b.Error == nil || !strings.Contains(*b.Error, "must not be writable") || len(b.List) != len(builtinActions) {
		t.Errorf("writable actions.yaml trusted: %+v", b)
	}
	_ = os.Chmod(ActionsFile, 0o644)
	// So is the marker.
	_ = os.Chmod(ActionsMarker, 0o666)
	if ActionsEnabled() {
		t.Error("a marker anyone could write turned actions on")
	}
	_ = os.Chmod(ActionsMarker, 0o644)
}
