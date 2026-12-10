package zharpexporter

// macOS services: the Restart / Stop / Start service built-ins and the list of daemons they can
// act on, through launchd. Only the system daemons in /Library/LaunchDaemons are listed and
// accepted: the ones the Mac's owner or their software installed. Apple's own (/System/Library,
// and every com.apple.* label), the Zharp agent itself and the security and device-management
// tools below are never touched; SSH may be restarted but not stopped.
//
// The agent runs as root (a LaunchDaemon), so it runs launchctl itself, with exec (never a
// shell), through the runner's exec so the tests check every command on any system:
//
//	restart  launchctl kickstart -k system/<label>  (bootstrap first when it isn't loaded)
//	stop     launchctl bootout system/<label>       (unloaded until Start service or the next boot)
//	start    launchctl bootstrap system <plist>, then launchctl kickstart system/<label>
//
// and waits, within the action's time, until launchd reports the new state.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// MacServiceLabel is the agent's own LaunchDaemon (dist/cli_svc_darwin.go).
const MacServiceLabel = "io.zharp.collector"

const launchctlPath = "/bin/launchctl"

// launchDaemonsDir is where the daemons Zharp may act on live; tests point it elsewhere.
var launchDaemonsDir = "/Library/LaunchDaemons"

// A launchd label: reverse-DNS style, letters, digits, dots, dashes and underscores.
var launchdLabelRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,200}$`)

// normalizeLaunchdLabel checks a daemon's label. Labels are kept as given: launchd matches them
// exactly.
func normalizeLaunchdLabel(name string) (string, error) {
	n := strings.TrimSpace(name)
	if !launchdLabelRe.MatchString(n) || strings.Contains(n, "..") {
		return "", fmt.Errorf("%q is not a launchd label", name)
	}
	return n, nil
}

// macProtectedPrefixes are security and device-management tools: stopping them from Zharp would
// switch off what keeps the Mac safe or managed. Lower case.
var macProtectedPrefixes = []string{
	"com.crowdstrike.", "com.sentinelone.", "com.microsoft.wdav", "com.microsoft.fresno",
	"com.jamf.", "com.jamfsoftware.", "com.kandji.", "com.paloaltonetworks.", "com.carbonblack.",
	"com.vmware.carbonblack.", "com.sophos.", "com.objective-see.",
}

// protectedMacService says why a daemon can't be acted on from Zharp, or "".
func protectedMacService(label, verb string) string {
	l := strings.ToLower(strings.TrimSpace(label))
	switch {
	case l == MacServiceLabel:
		return "the Zharp agent's own service can't be restarted or stopped from Zharp"
	case strings.HasPrefix(l, "com.apple."):
		return label + " is part of macOS and can't be changed from Zharp"
	case verb == "stop" && (l == "com.openssh.sshd" || strings.HasSuffix(l, ".sshd")):
		return "stopping SSH would lock everyone out; restart it instead"
	}
	for _, p := range macProtectedPrefixes {
		if strings.HasPrefix(l, p) {
			return label + " is a security or device-management tool and can't be changed from Zharp"
		}
	}
	return ""
}

// launchdJob is what the agent reads from a daemon's plist.
type launchdJob struct {
	Label    string
	Path     string // the plist
	Program  string
	Stdout   string
	Stderr   string
	Disabled bool
}

// plistNode is any element of an XML property list.
type plistNode struct {
	XMLName xml.Name
	Text    string      `xml:",chardata"`
	Nodes   []plistNode `xml:",any"`
}

// parsePlist reads the keys actions need from an XML property list.
func parsePlist(data []byte) (launchdJob, error) {
	var doc struct {
		Dict plistNode `xml:"dict"`
	}
	dec := xml.NewDecoder(bytes.NewReader(data))
	dec.Strict = false
	if err := dec.Decode(&doc); err != nil {
		return launchdJob{}, fmt.Errorf("not a property list: %w", err)
	}
	var j launchdJob
	n := doc.Dict.Nodes
	for i := 0; i+1 < len(n); i++ {
		if n[i].XMLName.Local != "key" {
			continue
		}
		v := n[i+1]
		switch strings.TrimSpace(n[i].Text) {
		case "Label":
			j.Label = strings.TrimSpace(v.Text)
		case "Program":
			j.Program = strings.TrimSpace(v.Text)
		case "ProgramArguments":
			if j.Program == "" && len(v.Nodes) > 0 {
				j.Program = strings.TrimSpace(v.Nodes[0].Text)
			}
		case "StandardOutPath":
			j.Stdout = strings.TrimSpace(v.Text)
		case "StandardErrorPath":
			j.Stderr = strings.TrimSpace(v.Text)
		case "Disabled":
			j.Disabled = v.XMLName.Local == "true"
		}
		i++
	}
	if j.Label == "" {
		return j, errors.New("no Label")
	}
	return j, nil
}

// readLaunchdJob reads one plist, converting a binary one to XML with plutil first.
func (a *actionRunner) readLaunchdJob(ctx context.Context, path string) (launchdJob, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return launchdJob{}, err
	}
	if t := bytes.TrimSpace(data); !bytes.HasPrefix(t, []byte("<")) {
		out, _, err := a.exec(ctx, []string{"/usr/bin/plutil", "-convert", "xml1", "-o", "-", path}, false, 1<<20)
		if err != nil {
			return launchdJob{}, fmt.Errorf("plutil: %w", err)
		}
		data = out
	}
	j, err := parsePlist(data)
	j.Path = path
	return j, err
}

// launchDaemons are the daemons in /Library/LaunchDaemons with a valid, unprotected label, by label.
func (a *actionRunner) launchDaemons(ctx context.Context) []launchdJob {
	entries, err := os.ReadDir(launchDaemonsDir)
	if err != nil {
		return nil
	}
	var jobs []launchdJob
	seen := map[string]bool{}
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".plist") || e.IsDir() {
			continue
		}
		j, err := a.readLaunchdJob(ctx, filepath.Join(launchDaemonsDir, e.Name()))
		if err != nil || seen[j.Label] {
			continue
		}
		if n, err := normalizeLaunchdLabel(j.Label); err != nil || n != j.Label || protectedMacService(j.Label, "restart") != "" {
			continue
		}
		seen[j.Label] = true
		jobs = append(jobs, j)
		if len(jobs) == maxServices {
			break
		}
	}
	sort.Slice(jobs, func(i, k int) bool { return strings.ToLower(jobs[i].Label) < strings.ToLower(jobs[k].Label) })
	return jobs
}

// launchdListEntry is one line of `launchctl list`: its pid (0: not running) and last exit status.
type launchdListEntry struct {
	PID    int
	Status string
}

// parseLaunchctlList reads `launchctl list` (PID, Status, Label; "-" for no pid).
func parseLaunchctlList(out []byte) map[string]launchdListEntry {
	m := map[string]launchdListEntry{}
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) != 3 || f[0] == "PID" {
			continue
		}
		pid, _ := strconv.Atoi(f[0])
		m[f[2]] = launchdListEntry{PID: pid, Status: f[1]}
	}
	return m
}

// parseDisabled reads `launchctl print-disabled system`: "label" => disabled (true on older macOS).
func parseDisabled(out []byte) map[string]bool {
	m := map[string]bool{}
	re := regexp.MustCompile(`"([^"]+)"\s*=>\s*(\w+)`)
	for _, l := range strings.Split(string(out), "\n") {
		if g := re.FindStringSubmatch(l); g != nil {
			m[g[1]] = g[2] == "disabled" || g[2] == "true"
		}
	}
	return m
}

// listMacServices is the daemons in /Library/LaunchDaemons with their state, in systemd's words
// (Zharp shows those): active (running), failed (exited with an error), inactive (loaded and
// waiting, unloaded, or disabled).
func (a *actionRunner) listMacServices() []serviceInfo {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	jobs := a.launchDaemons(ctx)
	if jobs == nil {
		return nil
	}
	out, _, _ := a.exec(ctx, []string{launchctlPath, "list"}, false, 1<<20)
	loaded := parseLaunchctlList(out)
	dout, _, _ := a.exec(ctx, []string{launchctlPath, "print-disabled", "system"}, false, 1<<20)
	disabled := parseDisabled(dout)
	list := make([]serviceInfo, 0, len(jobs))
	for _, j := range jobs {
		s := serviceInfo{Name: j.Label, Description: filepath.Base(j.Program)}
		if j.Program == "" {
			s.Description = ""
		}
		if len(s.Description) > maxServiceDescLen {
			s.Description = strings.ToValidUTF8(s.Description[:maxServiceDescLen], "")
		}
		e, ok := loaded[j.Label]
		switch {
		case ok && e.PID > 0:
			s.Active, s.Sub = "active", "running"
		case ok && e.Status != "0" && e.Status != "-":
			s.Active, s.Sub = "failed", "exited "+e.Status
		case ok:
			s.Active, s.Sub = "inactive", "waiting"
		case disabled[j.Label] || (j.Disabled && !hasKey(disabled, j.Label)):
			s.Active, s.Sub = "inactive", "disabled"
		default:
			s.Active, s.Sub = "inactive", "unloaded"
		}
		list = append(list, s)
	}
	return list
}

func hasKey(m map[string]bool, k string) bool { _, ok := m[k]; return ok }

// launchdState is a daemon's state from `launchctl print system/<label>`.
type launchdState struct {
	Loaded   bool
	Running  bool
	PID      int
	LastExit string // "" when it never exited
}

// parseLaunchctlPrint reads the top level of `launchctl print system/<label>`.
func parseLaunchctlPrint(out []byte) launchdState {
	st := launchdState{Loaded: true}
	depth := 0
	for _, raw := range strings.Split(string(out), "\n") {
		l := strings.TrimSpace(raw)
		if l == "}" {
			depth--
			continue
		}
		if depth == 1 {
			k, v, ok := strings.Cut(l, " = ")
			if ok {
				switch k {
				case "state":
					st.Running = v == "running"
				case "pid":
					st.PID, _ = strconv.Atoi(v)
				case "last exit code":
					if !strings.HasPrefix(v, "(never") {
						st.LastExit = v
					}
				}
			}
		}
		if strings.HasSuffix(l, "{") {
			depth++
		}
	}
	if st.PID > 0 {
		st.Running = true
	}
	return st
}

// macServiceState asks launchd for a daemon's state: not loaded when launchctl can't find it.
func (a *actionRunner) macServiceState(ctx context.Context, label string) launchdState {
	sctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, code, err := a.exec(sctx, []string{launchctlPath, "print", "system/" + label}, false, 256*1024)
	if err != nil || code != 0 {
		return launchdState{}
	}
	return parseLaunchctlPrint(out)
}

// macServiceDisabled: launchd won't load the daemon (launchctl disable, or Disabled in its plist).
func (a *actionRunner) macServiceDisabled(ctx context.Context, j launchdJob) bool {
	out, _, _ := a.exec(ctx, []string{launchctlPath, "print-disabled", "system"}, false, 1<<20)
	if v, ok := parseDisabled(out)[j.Label]; ok {
		return v
	}
	return j.Disabled
}

// macPoll is how often the agent asks launchd whether a daemon got where it was sent.
var macPoll = 250 * time.Millisecond

// waitMacService asks for the state until ok says it's there, or the action's time runs out.
func (a *actionRunner) waitMacService(ctx context.Context, label string, ok func(launchdState) bool) (launchdState, bool) {
	for {
		st := a.macServiceState(ctx, label)
		if ok(st) {
			return st, true
		}
		select {
		case <-ctx.Done():
			return st, false
		case <-time.After(macPoll):
		}
	}
}

// launchctl runs one launchctl command. Its error is returned with launchctl's own words; the
// caller decides from launchd's state afterwards whether it matters (bootout, for one, can report
// "Operation now in progress" and finish on its own).
func (a *actionRunner) launchctl(ctx context.Context, args ...string) (string, error) {
	out, code, err := a.exec(ctx, append([]string{launchctlPath}, args...), true, 16*1024)
	msg := strings.TrimSpace(string(out))
	if err != nil || code != 0 {
		if msg == "" && err != nil {
			msg = err.Error()
		}
		return msg, errors.New(lastOutputLine(msg))
	}
	return msg, nil
}

// findLaunchDaemon is the daemon with this label in /Library/LaunchDaemons, read again now.
func (a *actionRunner) findLaunchDaemon(ctx context.Context, label string) (launchdJob, bool) {
	for _, j := range a.launchDaemons(ctx) {
		if j.Label == label {
			return j, true
		}
	}
	return launchdJob{}, false
}

// runMacService restarts, stops or starts a daemon and reports each step as it happens.
func (a *actionRunner) runMacService(ctx context.Context, def actionDef, p actionParams, res *actionResult,
	step func(time.Time, string), finish func(string, string) actionResult, timedOut func() actionResult) actionResult {
	verb := strings.TrimSuffix(def.ID, "-service")
	label := p.Name
	step(a.now(), map[string]string{"restart": "Restarting ", "stop": "Stopping ", "start": "Starting "}[verb]+label)
	fail := func(msg string) actionResult {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return timedOut()
		}
		step(a.now(), "Failed: "+msg)
		return finish("failed", msg)
	}
	job, found := a.findLaunchDaemon(ctx, label)
	if !found {
		return fail("there is no daemon " + label + " in " + launchDaemonsDir)
	}
	logs := newLogTail(job.Stdout, job.Stderr)
	ran := a.now()
	before := a.macServiceState(ctx, label)
	zero := 0

	if verb == "stop" {
		if !before.Loaded {
			res.ExitCode = &zero
			step(a.now(), label+" isn't loaded: nothing to stop")
			return finish("succeeded", "")
		}
		step(a.now(), "Running launchctl bootout system/"+label)
		_, err := a.launchctl(ctx, "bootout", "system/"+label)
		if _, gone := a.waitMacService(ctx, label, func(s launchdState) bool { return !s.Loaded }); !gone {
			if err != nil {
				return fail(err.Error())
			}
			return fail(label + " is still loaded")
		}
		res.ExitCode = &zero
		step(a.now(), "Stopped after "+humanSecs(a.now().Sub(ran)))
		step(a.now(), "Now unloaded: it loads again at the next boot, or with Start service")
		return finish("succeeded", "")
	}

	// start, or restart of a daemon that isn't loaded: load it first.
	bootstrapped := false
	if !before.Loaded {
		if a.macServiceDisabled(ctx, job) {
			return fail(label + " is disabled in launchd; turn it back on with: sudo launchctl enable system/" + label)
		}
		step(a.now(), "Running launchctl bootstrap system "+job.Path)
		_, err := a.launchctl(ctx, "bootstrap", "system", job.Path)
		if _, ok := a.waitMacService(ctx, label, func(s launchdState) bool { return s.Loaded }); !ok {
			if err != nil {
				return fail(err.Error())
			}
			return fail(label + " didn't load")
		}
		bootstrapped = true
	}
	st := a.macServiceState(ctx, label)
	var args []string
	switch {
	case st.Running && bootstrapped:
		// Loading it started it (RunAtLoad or KeepAlive).
	case st.Running && verb == "start":
		res.ExitCode = &zero
		step(a.now(), fmt.Sprintf("Already running (pid %d)", st.PID))
		return finish("succeeded", "")
	case st.Running:
		// -k kills the running process first; -p prints the new one's pid.
		args = []string{"kickstart", "-k", "-p", "system/" + label}
	default:
		args = []string{"kickstart", "-p", "system/" + label}
	}
	out := strconv.Itoa(st.PID)
	if args != nil {
		step(a.now(), "Running launchctl "+strings.Join(args, " "))
		var err error
		if out, err = a.launchctl(ctx, args...); err != nil {
			return fail(err.Error())
		}
		if len(args) == 4 {
			step(a.now(), fmt.Sprintf("Stopped (pid %d)", st.PID))
		}
	}
	if m := pidRe.FindStringSubmatch(out); m != nil && m[1] != "0" {
		step(a.now(), "Started (pid "+m[1]+")")
	} else {
		step(a.now(), "Started")
	}
	// Give it a moment: a daemon that dies straight away shows as exited.
	select {
	case <-ctx.Done():
	case <-time.After(a.settle):
	}
	now := a.macServiceState(ctx, label)
	res.LogLines = logs.read()
	switch {
	case now.Running:
		res.ExitCode = &zero
		step(a.now(), fmt.Sprintf("Now running (pid %d)", now.PID))
		return finish("succeeded", "")
	case now.LastExit == "" || now.LastExit == "0":
		res.ExitCode = &zero
		step(a.now(), "Ran and exited (code 0)")
		return finish("succeeded", "")
	}
	step(a.now(), "Exited with code "+now.LastExit)
	return finish("failed", label+" exited with code "+now.LastExit+" right after it started")
}

// pidRe is the pid `launchctl kickstart -p` prints.
var pidRe = regexp.MustCompile(`(\d+)\s*$`)

// logTail reads what a daemon wrote to its StandardOutPath and StandardErrorPath after it was
// (re)started: launchd keeps no journal of its own.
type logTail struct {
	files map[string]int64
}

func newLogTail(paths ...string) *logTail {
	t := &logTail{files: map[string]int64{}}
	for _, p := range paths {
		if p == "" || !filepath.IsAbs(p) {
			continue
		}
		if _, ok := t.files[p]; ok {
			continue
		}
		var size int64
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() {
			size = fi.Size()
		}
		t.files[p] = size
	}
	return t
}

// read is the first lines written since newLogTail, from each file in turn.
func (t *logTail) read() []string {
	var all []byte
	paths := make([]string, 0, len(t.files))
	for p := range t.files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		fi, err := f.Stat()
		if err != nil || !fi.Mode().IsRegular() {
			f.Close() //nolint:errcheck
			continue
		}
		from := t.files[p]
		if fi.Size() < from {
			from = 0 // rotated or truncated
		}
		if _, err := f.Seek(from, io.SeekStart); err == nil {
			b, _ := io.ReadAll(io.LimitReader(f, 64*1024))
			all = append(all, b...)
		}
		f.Close() //nolint:errcheck
	}
	if len(all) == 0 {
		return nil
	}
	return firstLines(all)
}
