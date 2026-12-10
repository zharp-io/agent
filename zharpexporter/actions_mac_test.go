package zharpexporter

// The macOS agent's rules, run on every system with fakes for launchctl and pfctl (the real
// thing is exercised on GitHub's macOS runners: actions_mac_e2e_test.go).

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// useMac makes the tests run the macOS agent's rules.
func useMac(t *testing.T) {
	t.Helper()
	ow, om, bl, ft := onWindows, onMac, builtinActions, actionsFileTrusted
	onWindows, onMac, builtinActions, actionsFileTrusted = false, true, builtinsFor("darwin"), func(string) error { return nil }
	t.Cleanup(func() { onWindows, onMac, builtinActions, actionsFileTrusted = ow, om, bl, ft })
}

func TestMacBuiltinsSayWhatRuns(t *testing.T) {
	useMac(t)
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
		if d.RunAs != MacRunAs {
			t.Errorf("%s runs as %q", d.ID, d.RunAs)
		}
		for _, other := range []string{"systemctl", "nft ", "sudo", "Service Control", "powershell", "pipe"} {
			if strings.Contains(d.Command, other) {
				t.Errorf("%s says %q: %s", d.ID, other, d.Command)
			}
		}
	}
	for id, want := range map[string]string{
		"restart-service":   "launchctl kickstart -k system/<label>",
		"stop-service":      "launchctl bootout system/<label>",
		"start-service":     "launchctl bootstrap system /Library/LaunchDaemons/<plist>",
		"block-ips":         "pfctl -a com.apple/zharp -t zharp_block -T add",
		"unblock-ips":       "pfctl -a com.apple/zharp -t zharp_block -T delete",
		"reboot-server":     "shutdown -r +1",
		"restart-container": "/var/run/docker.sock",
	} {
		if c := builtin(id).Command; !strings.Contains(c, want) {
			t.Errorf("%s: %q doesn't say %q", id, c, want)
		}
	}
	if builtin("reboot-server").Approval != "second-person" || builtin("block-ips").Approval != "admins" {
		t.Error("approvals changed")
	}
	argv, err := buildArgv(builtin("reboot-server"), actionParams{}, "/usr/local/bin/zharp-collector", "")
	if err != nil || !reflect.DeepEqual(argv, []string{"/sbin/shutdown", "-r", "+1", "Reboot asked for from Zharp"}) {
		t.Errorf("reboot argv: %q %v", argv, err)
	}
	if hint := actionsEnableHint(); hint != "sudo zharp-collector actions enable" {
		t.Error(hint)
	}
}

func TestMacCapabilities(t *testing.T) {
	useMac(t)
	withCapabilities(t, false, true, false)
	got := ids(runnableHere(builtinActions, false))
	for _, id := range []string{"restart-service", "block-ips", "unblock-ips", "reboot-server"} {
		if !got[id] {
			t.Errorf("root agent: %s missing", id)
		}
	}
	if got["restart-container"] {
		t.Error("containers offered without Docker")
	}
	withCapabilities(t, false, false, true)
	got = ids(runnableHere(builtinActions, false))
	if got["restart-service"] || got["block-ips"] || !got["restart-container"] {
		t.Errorf("agent not root: %v", got)
	}
}

func TestProtectedMacServices(t *testing.T) {
	useMac(t)
	for _, c := range []struct{ label, verb, want string }{
		{"io.zharp.collector", "restart", "agent's own"},
		{"com.apple.screensharing", "restart", "part of macOS"},
		{"com.Apple.Foo", "start", "part of macOS"},
		{"com.crowdstrike.falcond", "stop", "security or device-management"},
		{"com.jamf.management.daemon", "restart", "security or device-management"},
		{"com.openssh.sshd", "stop", "lock everyone out"},
		{"com.openssh.sshd", "restart", ""},
		{"com.example.web", "stop", ""},
	} {
		if got := protectedService(c.label, c.verb); (c.want == "" && got != "") || !strings.Contains(got, c.want) {
			t.Errorf("%s %s: %q", c.verb, c.label, got)
		}
	}
	for _, bad := range []string{"", "a/b", "../x", "-x", "a b", "a..b", "x;reboot"} {
		if _, err := normalizeUnit(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if n, err := normalizeUnit(" com.example.web "); err != nil || n != "com.example.web" {
		t.Errorf("label: %q %v", n, err)
	}
}

const printRunning = `system/com.example.web = {
	active count = 1
	path = /Library/LaunchDaemons/com.example.web.plist
	type = LaunchDaemon
	state = running

	program = /usr/local/bin/web
	arguments = {
		/usr/local/bin/web
	}

	pid = %d
	immediate reason = speculative
	forks = 0
	execs = 1
	last exit code = %s

	endpoints = {
		"com.example.web" = {
			state = active
		}
	}
}
`

func TestParseLaunchd(t *testing.T) {
	j, err := parsePlist([]byte(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>com.example.web</string>
	<key>ProgramArguments</key>
	<array><string>/usr/local/bin/web</string><string>--port</string></array>
	<key>EnvironmentVariables</key>
	<dict><key>Label</key><string>not this one</string></dict>
	<key>StandardErrorPath</key>
	<string>/var/log/web.err</string>
	<key>Disabled</key>
	<true/>
</dict>
</plist>`))
	if err != nil || j.Label != "com.example.web" || j.Program != "/usr/local/bin/web" || j.Stderr != "/var/log/web.err" || !j.Disabled {
		t.Fatalf("plist: %+v %v", j, err)
	}
	if _, err := parsePlist([]byte(`<plist><dict><key>Program</key><string>/x</string></dict></plist>`)); err == nil {
		t.Error("no label accepted")
	}
	l := parseLaunchctlList([]byte("PID\tStatus\tLabel\n412\t0\tcom.example.web\n-\t78\tcom.example.job\n-\t0\tcom.example.idle\n"))
	if l["com.example.web"].PID != 412 || l["com.example.job"].Status != "78" || l["com.example.idle"].PID != 0 {
		t.Errorf("list: %+v", l)
	}
	d := parseDisabled([]byte("disabled services = {\n\t\"com.example.off\" => disabled\n\t\"com.example.on\" => enabled\n\t\"com.old\" => true\n}\n"))
	if !d["com.example.off"] || d["com.example.on"] || !d["com.old"] {
		t.Errorf("disabled: %v", d)
	}
	st := parseLaunchctlPrint([]byte(fmt.Sprintf(printRunning, 512, "(never exited)")))
	if !st.Loaded || !st.Running || st.PID != 512 || st.LastExit != "" {
		t.Errorf("print: %+v", st)
	}
	st = parseLaunchctlPrint([]byte("system/com.example.job = {\n\tstate = not running\n\tlast exit code = 78: EX_CONFIG\n\tendpoints = {\n\t\tstate = running\n\t}\n}\n"))
	if st.Running || st.LastExit != "78: EX_CONFIG" {
		t.Errorf("print exited: %+v", st)
	}
}

// fakeLaunchd is launchd and pfctl as the runner sees them through its exec.
type fakeLaunchd struct {
	mu    sync.Mutex
	calls [][]string
	jobs  map[string]*fakeJob
	next  int
	// disabled labels (launchctl disable)
	disabled map[string]bool
	plutil   string // what plutil prints

	// pf
	main      string
	anchor    string
	enabled   bool
	table     map[string]bool
	tokens    int
	released  []string
	failMinus bool
}

type fakeJob struct {
	loaded, running bool
	pid             int
	exit            string
	path            string
	runAtLoad       bool
	dies            bool // exits with 78 as soon as it starts
}

func (f *fakeLaunchd) has(prefix ...string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.calls {
		if len(c) >= len(prefix) && reflect.DeepEqual(c[:len(prefix)], prefix) {
			n++
		}
	}
	return n
}

func (f *fakeLaunchd) start(j *fakeJob) {
	f.next++
	if j.dies {
		j.running, j.pid, j.exit = false, 0, "78: EX_CONFIG"
		return
	}
	j.running, j.pid = true, f.next
}

func (f *fakeLaunchd) run(_ context.Context, argv []string, _ bool, _ int) ([]byte, int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, argv)
	fail := func(msg string, code int) ([]byte, int, error) {
		return []byte(msg + "\n"), code, fmt.Errorf("exit status %d", code)
	}
	switch argv[0] {
	case "/usr/bin/plutil":
		return []byte(f.plutil), 0, nil
	case launchctlPath:
		args := argv[1:]
		label := func(t string) string { return strings.TrimPrefix(t, "system/") }
		switch args[0] {
		case "list":
			out := "PID\tStatus\tLabel\n"
			for l, j := range f.jobs {
				if !j.loaded {
					continue
				}
				pid := "-"
				if j.running {
					pid = strconv.Itoa(j.pid)
				}
				st := "0"
				if j.exit != "" {
					st = strings.SplitN(j.exit, ":", 2)[0]
				}
				out += pid + "\t" + st + "\t" + l + "\n"
			}
			return []byte(out), 0, nil
		case "print-disabled":
			out := "disabled services = {\n"
			for l := range f.disabled {
				out += "\t\"" + l + "\" => disabled\n"
			}
			return []byte(out + "}\n"), 0, nil
		case "print":
			j := f.jobs[label(args[1])]
			if j == nil || !j.loaded {
				return fail("Could not find service \""+label(args[1])+"\" in domain for system", 113)
			}
			out := "system/" + label(args[1]) + " = {\n\tstate = "
			if j.running {
				out += "running\n\tpid = " + strconv.Itoa(j.pid) + "\n"
			} else {
				out += "not running\n"
			}
			if j.exit != "" {
				out += "\tlast exit code = " + j.exit + "\n"
			} else {
				out += "\tlast exit code = (never exited)\n"
			}
			return []byte(out + "}\n"), 0, nil
		case "bootout":
			j := f.jobs[label(args[1])]
			if j == nil || !j.loaded {
				return fail("Boot-out failed: 3: No such process", 3)
			}
			j.loaded, j.running, j.pid = false, false, 0
			return nil, 0, nil
		case "bootstrap":
			for l, j := range f.jobs {
				if j.path == args[2] {
					if f.disabled[l] {
						return fail("Bootstrap failed: 5: Input/output error", 5)
					}
					j.loaded = true
					if j.runAtLoad {
						f.start(j)
					}
					return nil, 0, nil
				}
			}
			return fail("Bootstrap failed: 2: No such file or directory", 2)
		case "kickstart":
			kill := args[1] == "-k"
			j := f.jobs[label(args[len(args)-1])]
			if j == nil || !j.loaded {
				return fail("Could not find service", 113)
			}
			if kill || !j.running {
				f.start(j)
			}
			return []byte(strconv.Itoa(j.pid) + "\n"), 0, nil
		}
	case pfctlPath:
		args := strings.Join(argv[1:], " ")
		switch {
		case args == "-s rules":
			return []byte("No ALTQ support in kernel\nALTQ related functions disabled\n" + f.main), 0, nil
		case strings.HasPrefix(args, "-f "):
			f.main = "scrub-anchor \"com.apple/*\" all fragment reassemble\nanchor \"com.apple/*\" all\n"
			return []byte("pfctl: Use of -f option, could result in flushing of rules\n"), 0, nil
		case args == "-a "+PfAnchor+" -s rules":
			return []byte(f.anchor), 0, nil
		case strings.HasPrefix(args, "-a "+PfAnchor+" -f "):
			f.anchor = "block drop in quick from <zharp_block> to any\n"
			if f.table == nil {
				f.table = map[string]bool{}
			}
			return nil, 0, nil
		case args == "-s info":
			if f.enabled {
				return []byte("Status: Enabled for 0 days 00:01:02           Debug: Urgent\n"), 0, nil
			}
			return []byte("Status: Disabled for 0 days 00:00:00           Debug: Urgent\n"), 0, nil
		case args == "-E":
			f.enabled = true
			f.tokens++
			return []byte("No ALTQ support in kernel\npf enabled\nToken : " + strconv.Itoa(1000+f.tokens) + "\n"), 0, nil
		case strings.HasPrefix(args, "-X "):
			f.released = append(f.released, argv[2])
			f.enabled = false
			return []byte("pf disabled\n"), 0, nil
		case strings.HasPrefix(args, "-a "+PfAnchor+" -t "+PfTable+" -T "):
			rest := strings.Fields(strings.TrimPrefix(args, "-a "+PfAnchor+" -t "+PfTable+" -T "))
			if f.table == nil {
				return fail("pfctl: Table does not exist.", 1)
			}
			switch rest[0] {
			case "add":
				for _, ip := range rest[1:] {
					f.table[ip] = true
				}
				return []byte(fmt.Sprintf("No ALTQ support in kernel\nALTQ related functions disabled\n%d/%d addresses added.\n", len(rest)-1, len(rest)-1)), 0, nil
			case "delete":
				for _, ip := range rest[1:] {
					delete(f.table, ip)
				}
				return []byte(fmt.Sprintf("%d/%d addresses deleted.\n", len(rest)-1, len(rest)-1)), 0, nil
			case "show":
				out := ""
				for ip := range f.table {
					out += "   " + ip + "\n"
				}
				return []byte(out), 0, nil
			}
		}
	}
	return fail("unexpected command: "+strings.Join(argv, " "), 1)
}

func writePlist(t *testing.T, dir, file, label string, extra string) string {
	t.Helper()
	p := filepath.Join(dir, file)
	body := `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>Label</key><string>` + label + `</string>
<key>ProgramArguments</key><array><string>/usr/local/bin/` + label + `</string></array>` + extra + `</dict></plist>`
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func macRunner(t *testing.T) (*actionRunner, *fakeLaunchd, time.Time, string) {
	t.Helper()
	useMac(t)
	dir := t.TempDir()
	old := launchDaemonsDir
	launchDaemonsDir = dir
	oldPoll := macPoll
	macPoll = time.Millisecond
	t.Cleanup(func() { launchDaemonsDir, macPoll = old, oldPoll })
	fl := &fakeLaunchd{jobs: map[string]*fakeJob{}, disabled: map[string]bool{}}
	a, now := testRunner(t, true, &fakeExec{})
	a.exec = fl.run
	return a, fl, now, dir
}

func TestListMacServices(t *testing.T) {
	a, fl, _, dir := macRunner(t)
	fl.jobs["com.example.web"] = &fakeJob{loaded: true, running: true, pid: 412, path: writePlist(t, dir, "com.example.web.plist", "com.example.web", "")}
	fl.jobs["com.example.job"] = &fakeJob{loaded: true, exit: "78: EX_CONFIG", path: writePlist(t, dir, "com.example.job.plist", "com.example.job", "")}
	fl.jobs["com.example.idle"] = &fakeJob{loaded: true, path: writePlist(t, dir, "com.example.idle.plist", "com.example.idle", "")}
	writePlist(t, dir, "com.example.off.plist", "com.example.off", "")
	fl.disabled["com.example.off"] = true
	writePlist(t, dir, "other-name.plist", "com.example.unloaded", "")
	writePlist(t, dir, "io.zharp.collector.plist", "io.zharp.collector", "")
	writePlist(t, dir, "com.apple.thing.plist", "com.apple.thing", "")
	writePlist(t, dir, "com.crowdstrike.falcond.plist", "com.crowdstrike.falcond", "")
	_ = os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("x"), 0o644)
	// A binary plist goes through plutil.
	_ = os.WriteFile(filepath.Join(dir, "com.example.bin.plist"), []byte("bplist00\x01\x02"), 0o644)
	fl.plutil = `<plist><dict><key>Label</key><string>com.example.bin</string><key>Program</key><string>/opt/bin/thing</string></dict></plist>`

	got := map[string]string{}
	var names []string
	for _, s := range a.listServices() {
		got[s.Name] = s.Active + "/" + s.Sub + " " + s.Description
		names = append(names, s.Name)
	}
	want := map[string]string{
		"com.example.web":      "active/running com.example.web",
		"com.example.job":      "failed/exited 78 com.example.job",
		"com.example.idle":     "inactive/waiting com.example.idle",
		"com.example.off":      "inactive/disabled com.example.off",
		"com.example.unloaded": "inactive/unloaded com.example.unloaded",
		"com.example.bin":      "inactive/unloaded thing",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("services:\n got %v\nwant %v", got, want)
	}
	if names[0] != "com.example.bin" {
		t.Errorf("not sorted: %q", names)
	}
}

func TestMacServiceActions(t *testing.T) {
	a, fl, now, dir := macRunner(t)
	logFile := filepath.Join(t.TempDir(), "web.log")
	_ = os.WriteFile(logFile, []byte("old line\n"), 0o644)
	web := &fakeJob{loaded: true, running: true, pid: 412, runAtLoad: true,
		path: writePlist(t, dir, "com.example.web.plist", "com.example.web", `<key>StandardOutPath</key><string>`+logFile+`</string><key>RunAtLoad</key><true/>`)}
	fl.jobs["com.example.web"] = web
	fl.jobs["com.example.bad"] = &fakeJob{dies: true, path: writePlist(t, dir, "com.example.bad.plist", "com.example.bad", "")}
	fl.jobs["com.example.off"] = &fakeJob{path: writePlist(t, dir, "com.example.off.plist", "com.example.off", "")}
	fl.disabled["com.example.off"] = true
	fl.next = 1000
	q := now.Format(time.RFC3339)
	texts := func(r actionResult) []string {
		var s []string
		for _, st := range r.Steps {
			s = append(s, st.Text)
		}
		return s
	}

	// Restart: kickstart -k, a new pid.
	r := a.execute(sr(a, actionRun{RunID: 1, ActionID: "restart-service", Params: map[string]any{"name": "com.example.web"}, QueuedAt: q}))
	if r.Status != "succeeded" || fl.has(launchctlPath, "kickstart", "-k", "-p", "system/com.example.web") != 1 || web.pid != 1001 {
		t.Fatalf("restart: %+v %q", r, fl.calls)
	}
	if want := []string{"Restarting com.example.web", "Running launchctl kickstart -k -p system/com.example.web", "Stopped (pid 412)", "Started (pid 1001)", "Now running (pid 1001)"}; !reflect.DeepEqual(texts(r), want) {
		t.Errorf("restart steps: %q", texts(r))
	}

	// Stop: bootout, unloaded.
	r = a.execute(sr(a, actionRun{RunID: 2, ActionID: "stop-service", Params: map[string]any{"name": "com.example.web"}, QueuedAt: q}))
	if r.Status != "succeeded" || web.loaded || fl.has(launchctlPath, "bootout", "system/com.example.web") != 1 {
		t.Fatalf("stop: %+v", r)
	}
	if s := texts(r); s[len(s)-1] != "Now unloaded: it loads again at the next boot, or with Start service" {
		t.Errorf("stop steps: %q", s)
	}
	// Stop again: nothing to do.
	r = a.execute(sr(a, actionRun{RunID: 3, ActionID: "stop-service", Params: map[string]any{"name": "com.example.web"}, QueuedAt: q}))
	if r.Status != "succeeded" || !strings.Contains(texts(r)[1], "isn't loaded") {
		t.Fatalf("stop twice: %+v", r)
	}

	// Start: bootstrap (RunAtLoad starts it), kickstart -p reports the pid.
	r = a.execute(sr(a, actionRun{RunID: 4, ActionID: "start-service", Params: map[string]any{"name": "com.example.web"}, QueuedAt: q}))
	if r.Status != "succeeded" || !web.running || fl.has(launchctlPath, "bootstrap", "system", web.path) != 1 {
		t.Fatalf("start: %+v %q", r, fl.calls)
	}
	if s := texts(r); s[1] != "Running launchctl bootstrap system "+web.path || s[len(s)-1] != fmt.Sprintf("Now running (pid %d)", web.pid) {
		t.Errorf("start steps: %q", s)
	}
	// Start while running: nothing to do.
	r = a.execute(sr(a, actionRun{RunID: 5, ActionID: "start-service", Params: map[string]any{"name": "com.example.web"}, QueuedAt: q}))
	if r.Status != "succeeded" || !strings.HasPrefix(texts(r)[1], "Already running") {
		t.Fatalf("start twice: %+v", r)
	}

	// A daemon that exits straight away fails, with its code.
	r = a.execute(sr(a, actionRun{RunID: 6, ActionID: "start-service", Params: map[string]any{"name": "com.example.bad"}, QueuedAt: q}))
	if r.Status != "failed" || !strings.Contains(r.Error, "exited with code 78") {
		t.Fatalf("bad: %+v", r)
	}
	// A disabled one says how to turn it back on.
	r = a.execute(sr(a, actionRun{RunID: 7, ActionID: "start-service", Params: map[string]any{"name": "com.example.off"}, QueuedAt: q}))
	if r.Status != "failed" || !strings.Contains(r.Error, "sudo launchctl enable system/com.example.off") {
		t.Fatalf("disabled: %+v", r)
	}

	// Refusals run nothing.
	n := len(fl.calls)
	for i, c := range []struct{ id, name, want string }{
		{"restart-service", "com.example.nope", "not one of the services"},
		{"restart-service", "io.zharp.collector", "agent's own"},
		{"stop-service", "com.apple.screensharing", "part of macOS"},
		{"stop-service", "com.openssh.sshd", "lock everyone out"},
		{"restart-service", "x;reboot", "not a launchd label"},
	} {
		r := a.execute(sr(a, actionRun{RunID: int64(10 + i), ActionID: c.id, Params: map[string]any{"name": c.name}, QueuedAt: q}))
		if r.Status != "refused" || !strings.Contains(r.Error, c.want) {
			t.Errorf("%s %s: %+v", c.id, c.name, r)
		}
	}
	for _, c := range fl.calls[n:] {
		if c[1] != "list" && c[1] != "print-disabled" {
			t.Errorf("a refused run ran %q", c)
		}
	}
}

func TestMacLogTail(t *testing.T) {
	dir := t.TempDir()
	out, errf := filepath.Join(dir, "out.log"), filepath.Join(dir, "err.log")
	_ = os.WriteFile(out, []byte("before\n"), 0o644)
	lt := newLogTail(out, errf, "relative.log", "")
	_ = os.WriteFile(out, []byte("before\nafter 1\n\nafter 2\n"), 0o644)
	_ = os.WriteFile(errf, []byte("boom\n"), 0o644)
	if got := lt.read(); !reflect.DeepEqual(got, []string{"boom", "after 1", "after 2"}) {
		t.Errorf("lines: %q", got)
	}
}

func usePfFiles(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	old, oldW, oldT := pfFiles, pfRulesWriter, pfRulesTrusted
	pfFiles.rules, pfFiles.token, pfFiles.conf = filepath.Join(dir, "block.pf"), filepath.Join(dir, "pf-token"), filepath.Join(dir, "pf.conf")
	pfRulesWriter = func() error { return os.WriteFile(pfFiles.rules, []byte(PfRules), 0o644) }
	pfRulesTrusted = func(p string) error { _, err := os.Stat(p); return err }
	t.Cleanup(func() { pfFiles, pfRulesWriter, pfRulesTrusted = old, oldW, oldT })
	_ = os.WriteFile(pfFiles.conf, []byte("scrub-anchor \"com.apple/*\"\nanchor \"com.apple/*\"\nload anchor \"com.apple\" from \"/etc/pf.anchors/com.apple\"\n"), 0o644)
	return dir
}

func TestMacBlockIPs(t *testing.T) {
	a, fl, now, _ := macRunner(t)
	dir := usePfFiles(t)
	file := filepath.Join(dir, "blocked-ips.json")
	a.blocks = newBlockList(file)
	q := now.Format(time.RFC3339)

	// A stock Mac: pf off, no rules loaded since boot.
	r := a.execute(sr(a, actionRun{RunID: 81, ActionID: "block-ips", Params: map[string]any{"ips": []any{"203.0.113.7"}, "hours": 2}, QueuedAt: q}))
	if r.Status != "succeeded" || !fl.table["203.0.113.7"] || !fl.enabled {
		t.Fatalf("block: %+v %q", r, fl.calls)
	}
	var steps []string
	for _, s := range r.Steps {
		steps = append(steps, s.Text)
	}
	for _, want := range []string{"Loaded " + pfFiles.conf + " (unchanged)", "Loaded the block rule into the pf anchor com.apple/zharp", "Turned pf on (pfctl -E)", "Running /sbin/pfctl -a com.apple/zharp -t zharp_block -T add 203.0.113.7", "Blocked 203.0.113.7 for 2 hours"} {
		if !strings.Contains(strings.Join(steps, "\n"), want) {
			t.Errorf("steps lack %q: %q", want, steps)
		}
	}
	if r.Output != "1/1 addresses added.\n" {
		t.Errorf("output: %q", r.Output)
	}
	if raw, _ := os.ReadFile(pfFiles.token); strings.TrimSpace(string(raw)) != "1001" {
		t.Errorf("token: %q", raw)
	}
	if raw, _ := os.ReadFile(pfFiles.rules); string(raw) != PfRules {
		t.Errorf("rules file: %q", raw)
	}
	// A second block: everything is in place, only the add.
	calls := len(fl.calls)
	r = a.execute(sr(a, actionRun{RunID: 82, ActionID: "block-ips", Params: map[string]any{"ips": []any{"198.51.100.0/24"}, "hours": 0}, QueuedAt: q}))
	if r.Status != "succeeded" || r.Steps[len(r.Steps)-1].Text != "Blocked 198.51.100.0/24 until removed" || fl.tokens != 1 || fl.has(pfctlPath, "-a", PfAnchor, "-f") != 1 {
		t.Fatalf("second block: %+v %q", r, fl.calls[calls:])
	}
	var m map[string]blockEntry
	raw, _ := os.ReadFile(file)
	if err := json.Unmarshal(raw, &m); err != nil || m["203.0.113.7"].Until == nil || !m["203.0.113.7"].Until.Equal(now.Add(2*time.Hour)) || m["198.51.100.0/24"].Until != nil {
		t.Fatalf("recorded: %s %v", raw, err)
	}

	// A reboot: pf is off again, the anchor and table are gone. The sweep at start puts the blocks back.
	fl.enabled, fl.anchor, fl.table, fl.main = false, "", nil, ""
	a.expireBlocks()
	if !fl.table["203.0.113.7"] || !fl.table["198.51.100.0/24"] || !fl.enabled {
		t.Fatalf("not restored: %v %q", fl.table, fl.calls)
	}
	// Not again within the minute.
	calls = len(fl.calls)
	a.expireBlocks()
	if len(fl.calls) != calls {
		t.Fatal("swept twice in a minute")
	}
	// Two hours later the first block has ended.
	later := now.Add(2*time.Hour + time.Second)
	a.now = func() time.Time { return later }
	a.expireBlocks()
	if fl.table["203.0.113.7"] || !fl.table["198.51.100.0/24"] || len(fl.released) != 0 {
		t.Fatalf("expiry: %v released %v", fl.table, fl.released)
	}
	// Unblocking the last one gives pf back.
	r = a.execute(sr(a, actionRun{RunID: 83, ActionID: "unblock-ips", Params: map[string]any{"ips": []any{"198.51.100.0/24"}}, QueuedAt: later.Format(time.RFC3339)}))
	if r.Status != "succeeded" || len(fl.table) != 0 || !reflect.DeepEqual(fl.released, []string{"1002"}) || fl.enabled {
		t.Fatalf("unblock: %+v table %v released %v", r, fl.table, fl.released)
	}
	if raw, _ = os.ReadFile(file); strings.TrimSpace(string(raw)) != "{}" {
		t.Fatalf("after unblock: %s", raw)
	}
	if _, err := os.Stat(pfFiles.token); !os.IsNotExist(err) {
		t.Error("token kept")
	}
	// Unblocking when pf has no table (after a reboot) is fine.
	fl.table = nil
	if r = a.execute(sr(a, actionRun{RunID: 84, ActionID: "unblock-ips", Params: map[string]any{"ips": []any{"203.0.113.9"}}, QueuedAt: later.Format(time.RFC3339)})); r.Status != "succeeded" {
		t.Fatalf("unblock without a table: %+v", r)
	}

	// Someone's own pf rules that don't read com.apple/*: refused with what to add, nothing changed.
	fl.main = "block in on en0 proto tcp to port 23\n"
	loads := fl.has(pfctlPath, "-f", pfFiles.conf)
	r = a.execute(sr(a, actionRun{RunID: 85, ActionID: "block-ips", Params: map[string]any{"ips": []any{"203.0.113.7"}}, QueuedAt: later.Format(time.RFC3339)}))
	if r.Status != "failed" || !strings.Contains(r.Error, `anchor "com.apple/*"`) || fl.has(pfctlPath, "-f", pfFiles.conf) != loads {
		t.Fatalf("own rules: %+v", r)
	}
}

func TestPfTableArgv(t *testing.T) {
	argv, err := pfTableArgv("add", []string{"203.0.113.7", "2001:db8::/32"})
	if err != nil || strings.Join(argv, " ") != "/sbin/pfctl -a com.apple/zharp -t zharp_block -T add 203.0.113.7 2001:db8::/32" {
		t.Fatalf("argv: %q %v", argv, err)
	}
	for _, bad := range []string{"-f/etc/passwd", "1.2.3.4 ", "<zharp>"} {
		if _, err := pfTableArgv("add", []string{bad}); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestMacCustomActions(t *testing.T) {
	useMac(t)
	defs, errs := parseActionsYAML([]byte(`
- id: status
  label: Status
  run: ["/bin/launchctl", "print", "system/{label}"]
  params:
    label: { type: enum, values: ["com.example.web"] }
- id: as-root
  label: Root
  run: /usr/bin/id -un
  run_as: root
- id: as-agent
  label: Agent
  run: /usr/bin/id
  run_as: zharp
- id: as-bob
  label: Bob
  run: /usr/bin/id
  run_as: bob
`))
	if len(defs) != 3 || defs[0].RunAs != ActionsUser || defs[1].RunAs != "root" || defs[2].RunAs != "bob" {
		t.Fatalf("defs: %+v\nerrs: %q", defs, errs)
	}
	if len(errs) != 1 || !strings.Contains(errs[0], "on macOS the agent runs as root") {
		t.Errorf("errs: %q", errs)
	}
	argv, err := buildArgv(defs[0], actionParams{Custom: map[string]string{"label": "com.example.web"}}, "/usr/local/bin/zharp-collector", "")
	if err != nil || !reflect.DeepEqual(argv, []string{"/bin/launchctl", "print", "system/com.example.web"}) {
		t.Errorf("argv: %q %v", argv, err)
	}

	// The runner runs them as their run_as itself (no sudo, no root helper).
	fe := &fakeExec{}
	a, now := testRunner(t, true, fe)
	file := filepath.Join(t.TempDir(), "actions.yaml")
	_ = os.WriteFile(file, []byte("- id: who\n  label: Who\n  run: /usr/bin/id -un\n"), 0o644)
	a.reg = newActionRegistry(file)
	a.reg.reload(now)
	var ranAs string
	a.execAs = func(_ context.Context, runAs string, argv []string, _ bool, _ int) ([]byte, int, error) {
		ranAs = runAs
		return []byte("zharp-actions\n"), 0, nil
	}
	r := a.execute(sr(a, actionRun{RunID: 90, ActionID: "who", QueuedAt: now.Format(time.RFC3339)}))
	if r.Status != "succeeded" || ranAs != ActionsUser || r.Output != "zharp-actions\n" || len(fe.calls) != 0 {
		t.Fatalf("custom: %+v as %q, exec %q", r, ranAs, fe.calls)
	}
}
