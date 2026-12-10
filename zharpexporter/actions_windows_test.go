//go:build windows

package zharpexporter

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// useWindows makes the tests run the Windows agent's rules (TestMain starts them as Linux).
func useWindows(t *testing.T) {
	t.Helper()
	ow, bl, ft := onWindows, builtinActions, actionsFileTrusted
	onWindows, builtinActions, actionsFileTrusted = true, builtinsFor("windows"), checkActionsFileTrusted
	t.Cleanup(func() { onWindows, builtinActions, actionsFileTrusted = ow, bl, ft })
}

func TestWindowsBuiltinsSayWhatRuns(t *testing.T) {
	useWindows(t)
	got := ids(builtinActions)
	for _, id := range []string{"restart-service", "stop-service", "start-service", "block-ips", "unblock-ips", "reboot-server", "restart-container", "kill-container"} {
		if !got[id] {
			t.Errorf("%s missing", id)
		}
	}
	for _, id := range []string{"isolate-server", "release-isolation"} {
		if got[id] {
			t.Errorf("%s is Linux-only", id)
		}
	}
	for _, d := range builtinActions {
		if d.RunAs != SystemRunAs {
			t.Errorf("%s runs as %q", d.ID, d.RunAs)
		}
		for _, linux := range []string{"systemctl", "nft ", "sudo", "/etc/zharp"} {
			if strings.Contains(d.Command, linux) {
				t.Errorf("%s says %q: %s", d.ID, linux, d.Command)
			}
		}
	}
	for id, want := range map[string]string{
		"restart-service":   "Service Control Manager",
		"block-ips":         "New-NetFirewallRule -Group Zharp",
		"unblock-ips":       "Remove-NetFirewallRule",
		"reboot-server":     "shutdown /r /t 15",
		"restart-container": `\\.\pipe\docker_engine`,
	} {
		if c := builtin(id).Command; !strings.Contains(c, want) {
			t.Errorf("%s: %q doesn't say %q", id, c, want)
		}
	}
	if builtin("reboot-server").Approval != "second-person" {
		t.Error("reboot-server must need a second person")
	}
	argv, err := buildArgv(builtin("reboot-server"), actionParams{}, "", "")
	if err != nil || !strings.HasSuffix(argv[0], `\System32\shutdown.exe`) || strings.Join(argv[1:], " ") != "/r /t 15 /c Reboot asked for from Zharp" {
		t.Errorf("reboot argv: %q %v", argv, err)
	}
}

func TestWindowsCapabilities(t *testing.T) {
	useWindows(t)
	withCapabilities(t, false, true, false)
	got := ids(runnableHere(builtinActions, false))
	for _, id := range []string{"restart-service", "block-ips", "unblock-ips", "reboot-server"} {
		if !got[id] {
			t.Errorf("elevated agent: %s missing", id)
		}
	}
	for _, id := range []string{"restart-container", "restart-deployment", "isolate-server"} {
		if got[id] {
			t.Errorf("elevated agent without Docker: %s offered", id)
		}
	}
	withCapabilities(t, false, false, true)
	got = ids(runnableHere(builtinActions, false))
	if got["restart-service"] || got["block-ips"] || got["reboot-server"] || !got["restart-container"] {
		t.Errorf("not elevated, with Docker: %v", got)
	}
}

func TestDockerNamedPipe(t *testing.T) {
	t.Setenv("DOCKER_HOST", "npipe:////./pipe/zharp_no_such_pipe")
	if dockerAvailable() {
		t.Error("a pipe that doesn't exist counts as Docker")
	}
	t.Setenv("DOCKER_HOST", "")
	if defaultDockerHost() != "npipe:////./pipe/docker_engine" {
		t.Fatalf("default: %s", defaultDockerHost())
	}
	if _, err := os.Stat(`\\.\pipe\docker_engine`); err != nil {
		t.Skip("Docker isn't running here")
	}
	if !dockerAvailable() {
		t.Error("Docker's pipe exists but isn't seen")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	body, _, err := newDockerAPI().call(ctx, http.MethodGet, "/_ping", nil)
	if err != nil || string(body) != "OK" {
		t.Fatalf("ping over the pipe: %q %v", body, err)
	}
}

func TestProtectedWindowsServices(t *testing.T) {
	useWindows(t)
	for _, name := range []string{"ZharpCollector", "zharpcollector", "WinDefend", "EventLog", "RpcSs", "RpcEptMapper", "DcomLaunch",
		"LSM", "SamSs", "Winmgmt", "mpssvc", "BFE", "Dhcp", "Dnscache", "PlugPlay", "Power"} {
		for _, verb := range []string{"restart", "stop", "start"} {
			if protectedService(name, verb) == "" {
				t.Errorf("%s %s is allowed", verb, name)
			}
		}
	}
	for _, name := range []string{"TermService", "sshd", "WinRM"} {
		if protectedService(name, "restart") != "" || protectedService(name, "stop") == "" {
			t.Errorf("%s: restart should be allowed and stop refused", name)
		}
	}
	for _, name := range []string{"Spooler", "W3SVC", "MSSQL$SQLEXPRESS", "com.docker.service"} {
		if why := protectedService(name, "stop"); why != "" {
			t.Errorf("%s: %s", name, why)
		}
	}
}

func TestWindowsServiceNames(t *testing.T) {
	useWindows(t)
	for _, ok := range []string{"Spooler", "MSSQL$SQLEXPRESS", "WireGuardTunnel$office", "Apple Mobile Device Service", "{0A1B2C3D}"} {
		if n, err := normalizeUnit(ok); err != nil || n != ok {
			t.Errorf("%q: %q %v", ok, n, err)
		}
	}
	for _, bad := range []string{"", "a/b", `a\b`, "-x", "a\nb", strings.Repeat("a", 257)} {
		if _, err := normalizeUnit(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestListWindowsServices(t *testing.T) {
	useWindows(t)
	list := listWindowsServices()
	if len(list) == 0 {
		t.Fatal("no services")
	}
	running := 0
	for _, s := range list {
		if protectedWindowsService(s.Name, "restart") != "" {
			t.Errorf("protected %s is listed", s.Name)
		}
		if _, err := normalizeWindowsService(s.Name); err != nil {
			t.Errorf("%s: %v", s.Name, err)
		}
		switch s.Active {
		case "active":
			running++
		case "inactive", "activating", "deactivating":
		default:
			t.Errorf("%s: active %q", s.Name, s.Active)
		}
		if strings.Contains(s.Name, "_") && strings.HasPrefix(strings.ToLower(s.Name), "cdpusersvc") {
			t.Errorf("per-user service %s listed", s.Name)
		}
	}
	if running == 0 {
		t.Error("no running services")
	}
}

func TestControlWindowsServiceErrors(t *testing.T) {
	ctx := context.Background()
	err := controlWindowsService(ctx, "restart", "ZharpNoSuchService", time.Now, func(string) {})
	if err == nil || !strings.Contains(err.Error(), "there is no service") {
		t.Fatalf("missing service: %v", err)
	}
	if processElevated() {
		t.Skip("elevated: restarting a real service is left to the end-to-end test")
	}
	err = controlWindowsService(ctx, "restart", "Spooler", time.Now, func(string) {})
	if err == nil || !strings.Contains(err.Error(), "denied") {
		t.Fatalf("not elevated: %v", err)
	}
}

func TestFirewallScript(t *testing.T) {
	argv, err := firewallArgv([]string{"203.0.113.7", "2001:db8::/32"}, false)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(argv[0], `\WindowsPowerShell\v1.0\powershell.exe`) || argv[1] != "-NoProfile" || argv[2] != "-NonInteractive" || argv[len(argv)-2] != "-Command" {
		t.Fatalf("argv: %q", argv[:len(argv)-1])
	}
	script := argv[len(argv)-1]
	for _, want := range []string{
		"@('203.0.113.7','2001:db8::/32')",
		`Remove-NetFirewallRule -Name "Zharp-Block-$ip" -ErrorAction SilentlyContinue`,
		`New-NetFirewallRule -Name "Zharp-Block-$ip"`,
		"-Group Zharp -Direction Inbound -Action Block -RemoteAddress $ip",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("script lacks %q:\n%s", want, script)
		}
	}
	argv, _ = firewallArgv([]string{"203.0.113.7"}, true)
	if s := argv[len(argv)-1]; strings.Contains(s, "New-NetFirewallRule") || !strings.Contains(s, "Remove-NetFirewallRule") {
		t.Errorf("unblock script:\n%s", s)
	}
	for _, bad := range []string{"1.2.3.4'; Stop-Computer; '", "1.2.3.4 ", "$(x)"} {
		if _, err := firewallScript([]string{bad}, false); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if FirewallRuleName("203.0.113.7") != "Zharp-Block-203.0.113.7" {
		t.Error(FirewallRuleName("203.0.113.7"))
	}
}

func TestBlockIPsRecordsAndExpires(t *testing.T) {
	useWindows(t)
	fe := &fakeExec{}
	a, now := testRunner(t, true, fe)
	file := filepath.Join(t.TempDir(), "blocked-ips.json")
	a.blocks = newBlockList(file)
	q := now.Format(time.RFC3339)

	r := a.execute(sr(a, actionRun{RunID: 81, ActionID: "block-ips", Params: map[string]any{"ips": []any{"203.0.113.7"}, "hours": 2}, QueuedAt: q}))
	if r.Status != "succeeded" || !strings.Contains(strings.Join(fe.calls[len(fe.calls)-1], " "), "New-NetFirewallRule") {
		t.Fatalf("block: %+v %q", r, fe.calls)
	}
	r = a.execute(sr(a, actionRun{RunID: 82, ActionID: "block-ips", Params: map[string]any{"ips": []any{"198.51.100.0/24"}, "hours": 0}, QueuedAt: q}))
	if r.Status != "succeeded" || r.Steps[len(r.Steps)-1].Text != "Blocked 198.51.100.0/24 until removed" {
		t.Fatalf("block until removed: %+v", r)
	}
	var m map[string]blockEntry
	raw, _ := os.ReadFile(file)
	if err := json.Unmarshal(raw, &m); err != nil || m["203.0.113.7"].Until == nil || !m["203.0.113.7"].Until.Equal(now.Add(2*time.Hour)) || m["198.51.100.0/24"].Until != nil {
		t.Fatalf("recorded: %s %v", raw, err)
	}

	// At start nothing has ended; two hours later the first block has.
	calls := len(fe.calls)
	a.expireBlocks()
	if len(fe.calls) != calls {
		t.Fatalf("removed a block that hasn't ended: %q", fe.calls[calls:])
	}
	later := now.Add(2*time.Hour + time.Second)
	a.now = func() time.Time { return later }
	a.expireBlocks()
	if len(fe.calls) != calls+1 {
		t.Fatalf("expired block not removed: %q", fe.calls[calls:])
	}
	script := fe.calls[calls][len(fe.calls[calls])-1]
	if !strings.Contains(script, "@('203.0.113.7')") || strings.Contains(script, "New-NetFirewallRule") {
		t.Fatalf("expiry script:\n%s", script)
	}
	raw, _ = os.ReadFile(file)
	if strings.Contains(string(raw), "203.0.113.7") || !strings.Contains(string(raw), "198.51.100.0/24") {
		t.Fatalf("after expiry: %s", raw)
	}
	// Not again within the minute.
	a.expireBlocks()
	if len(fe.calls) != calls+1 {
		t.Fatal("swept twice in a minute")
	}

	r = a.execute(sr(a, actionRun{RunID: 83, ActionID: "unblock-ips", Params: map[string]any{"ips": []any{"198.51.100.0/24"}}, QueuedAt: later.Format(time.RFC3339)}))
	if r.Status != "succeeded" || !strings.Contains(strings.Join(fe.calls[len(fe.calls)-1], " "), "Remove-NetFirewallRule") {
		t.Fatalf("unblock: %+v", r)
	}
	if raw, _ = os.ReadFile(file); strings.TrimSpace(string(raw)) != "{}" {
		t.Fatalf("after unblock: %s", raw)
	}
}

func TestWindowsCustomActions(t *testing.T) {
	useWindows(t)
	defs, errs := parseActionsYAML([]byte(`
- id: recycle
  label: Recycle pool
  run: ["powershell", "-NoProfile", "-NonInteractive", "-Command", "Restart-WebAppPool -Name {pool}"]
  params:
    pool: { type: enum, values: ["Default"] }
- id: tool
  label: Tool
  run: C:\Tools\tool.exe --now
  run_as: SYSTEM
- id: as-root
  label: Root
  run: C:\Tools\tool.exe
  run_as: root
- id: no-flags
  label: No flags
  run: powershell -Command Get-Date
- id: relative
  label: Relative
  run: tool.exe
`))
	if len(defs) != 2 || defs[0].ID != "recycle" || defs[1].ID != "tool" {
		t.Fatalf("defs: %+v\nerrs: %q", defs, errs)
	}
	for _, d := range defs {
		if d.RunAs != SystemRunAs {
			t.Errorf("%s runs as %q", d.ID, d.RunAs)
		}
	}
	if defs[1].Command != `C:\Tools\tool.exe --now` {
		t.Errorf("command: %q", defs[1].Command)
	}
	joined := strings.Join(errs, "\n")
	for _, want := range []string{"as-root): run_as \"root\": on Windows custom actions run as LocalSystem", "no-flags): run: powershell needs -NoProfile -NonInteractive", "relative): run: on Windows the program is an .exe's full path"} {
		if !strings.Contains(joined, want) {
			t.Errorf("errors lack %q:\n%s", want, joined)
		}
	}
	argv, err := buildArgv(defs[0], actionParams{Custom: map[string]string{"pool": "Default"}}, "", "")
	if err != nil || argv[len(argv)-1] != "Restart-WebAppPool -Name Default" || argv[0] != "powershell" {
		t.Errorf("argv: %q %v", argv, err)
	}
}

func TestActionsFilesNeedAdministrators(t *testing.T) {
	useWindows(t)
	dir := t.TempDir()
	file := filepath.Join(dir, "actions.yaml")
	if err := os.WriteFile(file, []byte("- id: tool\n  label: Tool\n  run: C:\\Tools\\tool.exe\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "actions-targets"), []byte("service:*\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// A file this test's user made is not one only Administrators and SYSTEM could have written.
	if err := actionsFileTrusted(file); err == nil {
		t.Skip("running as an administrator who owns the temp folder")
	}
	r := newActionRegistry(file)
	r.reload(time.Now())
	b := r.block(true)
	if len(b.List) != len(builtinActions) || b.Error == nil || !strings.Contains(*b.Error, "Administrators or SYSTEM") {
		t.Fatalf("untrusted actions.yaml used: %d actions, error %v", len(b.List), b.Error)
	}
	if scope, scoped := r.targets(); !scoped || len(scope) != 0 {
		t.Fatalf("untrusted actions-targets: %v %v", scope, scoped)
	}
}

func TestRunGroupEndsTheProcessTree(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "child.pid")
	script := "$p = Start-Process -FilePath ping.exe -ArgumentList '-n','60','127.0.0.1' -PassThru -WindowStyle Hidden; " +
		"Set-Content -Path '" + pidFile + "' -Value $p.Id; Start-Sleep -Seconds 60"
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	start := time.Now()
	_, _, err := runArgv(ctx, []string{powershellPath(), "-NoProfile", "-NonInteractive", "-Command", script}, true, 4096)
	if err == nil || time.Since(start) > 20*time.Second {
		t.Fatalf("not ended at the timeout: %v after %s", err, time.Since(start))
	}
	raw, rerr := os.ReadFile(pidFile)
	pid, perr := strconv.Atoi(strings.TrimSpace(string(raw)))
	if rerr != nil || perr != nil {
		t.Fatalf("the child never started: %v %v", rerr, perr)
	}
	time.Sleep(500 * time.Millisecond)
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, uint32(pid))
	if err != nil {
		return // gone
	}
	defer windows.CloseHandle(h) //nolint:errcheck
	if ev, _ := windows.WaitForSingleObject(h, 0); ev != windows.WAIT_OBJECT_0 {
		_ = windows.TerminateProcess(h, 1)
		t.Fatalf("the child (pid %d) outlived the action", pid)
	}

	// A normal run is untouched: output and exit code come back.
	out, code, err := runArgv(context.Background(), []string{powershellPath(), "-NoProfile", "-NonInteractive", "-Command", "Write-Output hi; exit 3"}, true, 4096)
	if code != 3 || strings.TrimSpace(string(out)) != "hi" || err == nil {
		t.Fatalf("normal run: %q %d %v", out, code, err)
	}
}
