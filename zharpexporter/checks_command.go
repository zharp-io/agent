package zharpexporter

// Command checks for Custom monitors that run on an agent. The commands live in a file on this
// server, never in Zharp: /etc/zharp/checks.yaml (on Windows %ProgramData%\Zharp\checks.yaml;
// ZHARP_CHECKS_FILE moves it). The agent advertises each command's id and label with every
// poll; a Custom monitor names one by id, and Zharp only ever sends that id back. The agent runs
// it with exec (never a shell), as the agent's own user, with a clean environment (none of the
// agent's own settings or keys), and reports:
//
//   - healthy when it exits with code 0;
//   - its stdout: a JSON object (or the last line holding one), or a bare number, is sent back
//     as the payload the monitor's rules and chart read.
//
// The file:
//
//	checks:
//	  - id: queue-depth
//	    label: Queue depth
//	    run: /opt/checks/queue-depth.sh
//	    timeout: 30s
//
// The same `run` rules as actions.yaml: one line split on spaces, or a list of arguments.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	defaultCommandTimeout = 30 * time.Second
	maxCommandTimeout     = 60 * time.Second
	maxCommandFileBytes   = 256 * 1024
	maxCommandStdout      = 64 * 1024
	maxCommandOutputText  = 2000
	maxCommands           = 100
)

// commandSpec is what a check names: one command from the file, by id.
type commandSpec struct {
	ID string `json:"id"`
}

// commandDef is one command from the file, as advertised to Zharp.
type commandDef struct {
	ID         string `json:"id"`
	Label      string `json:"label"`
	Command    string `json:"command"`
	TimeoutSec int    `json:"timeoutSec"`

	argv []string
}

// commandsBlock is what the agent advertises with every poll ("checkCommands").
type commandsBlock struct {
	File   string       `json:"file"`
	ReadAt *string      `json:"readAt"`
	Error  *string      `json:"error"`
	List   []commandDef `json:"list"`
}

// ChecksYAMLExample is what the installers write when there's no checks.yaml yet: comments
// only, so the agent offers no commands until someone adds one.
const ChecksYAMLExample = `# Commands a Zharp Custom monitor can run on this server ("Your agent runs it").
# Zharp never sends a command: a monitor picks one of the ids below, and the agent runs it.
# The agent re-reads this file every minute. Entries with mistakes are skipped and the reason
# shows in Zharp. Keep this file owned by root and writable only by root (on Windows: by
# Administrators and SYSTEM); the agent ignores it otherwise.
#
# Commands run without a shell: "run" is a list of arguments (or one line split on spaces).
# Exit code 0 is healthy; anything else is down. What the command prints (a JSON object, a JSON
# object on the last line, or a number) is what the monitor's rules and chart read.
#
# checks:
#   - id: queue-depth                  # ^[a-z0-9][a-z0-9-]{1,62}$
#     label: Queue depth
#     run: /opt/checks/queue-depth.sh
#     timeout: 30s                     # at most 60s
#   - id: backup-age
#     label: Last backup is recent
#     run: ["/usr/local/bin/check-backup", "--max-age", "26h"]
`

type commandEntry struct {
	ID      string    `yaml:"id"`
	Label   string    `yaml:"label"`
	Run     yaml.Node `yaml:"run"`
	Timeout yaml.Node `yaml:"timeout"`
}

// commandFile is the file, re-read at most once a minute and only when it changed.
type commandFile struct {
	mu        sync.Mutex
	path      string
	checkedAt time.Time
	modTime   time.Time
	size      int64
	readAt    *time.Time
	list      []commandDef
	errs      []string
}

var localCommands = &commandFile{}

// checksFilePath is where the commands are read from on this server.
func checksFilePath() string {
	if p := strings.TrimSpace(os.Getenv("ZHARP_CHECKS_FILE")); p != "" {
		return p
	}
	if runtime.GOOS == "windows" {
		base := os.Getenv("ProgramData")
		if base == "" {
			base = `C:\ProgramData`
		}
		return filepath.Join(base, "Zharp", "checks.yaml")
	}
	return ActionsDir + "/checks.yaml"
}

// ChecksFile is where this server's command checks are read from (the installers put a
// commented example there when there's none).
func ChecksFile() string { return checksFilePath() }

// checksFileTrusted refuses a checks.yaml anyone but root (on Windows: Administrators or
// SYSTEM) could have changed: the agent runs what it lists. A variable so tests can use a
// file they own.
var checksFileTrusted = checkChecksFileTrusted

// load re-reads the file when a minute has passed and it changed. A missing file is no commands.
// Who may write it is checked on every reload, so a chmod or chown takes effect within a minute.
func (f *commandFile) load(now time.Time) {
	path := checksFilePath()
	if path == f.path && now.Sub(f.checkedAt) < actionsReloadEvery {
		return
	}
	f.checkedAt = now
	info, err := os.Stat(path)
	if err != nil {
		f.path, f.list, f.readAt, f.modTime, f.size = path, nil, nil, time.Time{}, 0
		f.errs = nil
		if !errors.Is(err, os.ErrNotExist) {
			f.errs = []string{"checks.yaml: " + err.Error()}
		}
		return
	}
	if err := checksFileTrusted(path); err != nil {
		f.path, f.list, f.readAt, f.modTime, f.size = path, nil, nil, time.Time{}, 0
		f.errs = []string{err.Error()}
		return
	}
	if path == f.path && info.ModTime().Equal(f.modTime) && info.Size() == f.size && f.readAt != nil {
		return
	}
	f.path, f.modTime, f.size = path, info.ModTime(), info.Size()
	if info.Size() > maxCommandFileBytes {
		f.list, f.errs = nil, []string{"checks.yaml is larger than 256 KB"}
		return
	}
	data, err := os.ReadFile(path)
	if err != nil {
		f.list, f.errs = nil, []string{"checks.yaml: " + err.Error()}
		return
	}
	at := now.UTC()
	f.readAt = &at
	f.list, f.errs = parseChecksYAML(data)
}

func (f *commandFile) block() commandsBlock {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.load(time.Now())
	b := commandsBlock{File: checksFilePath(), List: append([]commandDef{}, f.list...)}
	if f.readAt != nil {
		s := f.readAt.Format(time.RFC3339)
		b.ReadAt = &s
	}
	if len(f.errs) > 0 {
		e := strings.Join(f.errs, "; ")
		b.Error = &e
	}
	return b
}

func (f *commandFile) lookup(id string) (commandDef, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.load(time.Now())
	for _, d := range f.list {
		if d.ID == id {
			return d, true
		}
	}
	return commandDef{}, false
}

// parseChecksYAML reads checks.yaml: a list of commands, or a mapping with `checks:`. Bad
// entries are skipped and described in the returned errors; the rest are usable.
func parseChecksYAML(data []byte) ([]commandDef, []string) {
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, []string{"checks.yaml: " + err.Error()}
	}
	var entries []commandEntry
	if len(doc.Content) > 0 {
		root := doc.Content[0]
		var err error
		switch root.Kind {
		case yaml.SequenceNode:
			err = root.Decode(&entries)
		case yaml.MappingNode:
			for i := 0; i < len(root.Content); i += 2 {
				if k := root.Content[i].Value; k != "checks" {
					return nil, []string{fmt.Sprintf("checks.yaml: must be a list of checks, or checks: with a list (%q is not a setting)", k)}
				}
			}
			var wrapped struct {
				Checks []commandEntry `yaml:"checks"`
			}
			err = root.Decode(&wrapped)
			entries = wrapped.Checks
		default:
			if !(root.Kind == yaml.ScalarNode && root.Tag == "!!null") {
				err = errors.New("must be a list of checks")
			}
		}
		if err != nil {
			return nil, []string{"checks.yaml: " + err.Error()}
		}
	}
	seen := map[string]bool{}
	var out []commandDef
	var errs []string
	for i, e := range entries {
		name := fmt.Sprintf("entry %d", i+1)
		if e.ID != "" {
			name = fmt.Sprintf("entry %d (%s)", i+1, e.ID)
		}
		if len(out) >= maxCommands {
			errs = append(errs, fmt.Sprintf("only the first %d checks are used", maxCommands))
			break
		}
		def, err := validateCommand(e)
		if err == nil && seen[def.ID] {
			err = errors.New("id is used twice")
		}
		if err != nil {
			errs = append(errs, name+": "+err.Error())
			continue
		}
		seen[def.ID] = true
		out = append(out, def)
	}
	return out, errs
}

func validateCommand(e commandEntry) (commandDef, error) {
	d := commandDef{ID: strings.TrimSpace(e.ID), Label: strings.TrimSpace(e.Label)}
	if !customIDRe.MatchString(d.ID) {
		return d, errors.New("id must match ^[a-z0-9][a-z0-9-]{1,62}$")
	}
	if d.Label == "" {
		d.Label = d.ID
	}
	if len(d.Label) > 80 {
		return d, errors.New("label is longer than 80 characters")
	}
	// No params: a check's command is fixed, so a {placeholder} is refused like any undeclared one.
	argv, err := parseRun(e.Run, nil)
	if err != nil {
		return d, err
	}
	d.argv, d.Command = argv, strings.Join(argv, " ")
	to := defaultCommandTimeout
	if e.Timeout.Kind != 0 && strings.TrimSpace(e.Timeout.Value) != "" {
		if to, err = parseTimeout(e.Timeout); err != nil {
			return d, err
		}
		if to > maxCommandTimeout {
			return d, fmt.Errorf("timeout %q is over the 60s maximum for checks", e.Timeout.Value)
		}
	}
	d.TimeoutSec = int(to / time.Second)
	return d, nil
}

// commandEnv is the environment a check runs with: enough to find programs and read time and
// language settings, nothing of the agent's own (its API key, proxies, collector settings).
func commandEnv(id string) []string {
	keep := map[string]bool{
		"PATH": true, "HOME": true, "USER": true, "LOGNAME": true, "LANG": true, "LC_ALL": true, "TZ": true,
		"SYSTEMROOT": true, "WINDIR": true, "TEMP": true, "TMP": true, "PATHEXT": true, "COMSPEC": true, "PROGRAMDATA": true,
	}
	var env []string
	for _, kv := range os.Environ() {
		k, _, ok := strings.Cut(kv, "=")
		if ok && keep[strings.ToUpper(k)] {
			env = append(env, kv)
		}
	}
	return append(env, "ZHARP_CHECK_ID="+id)
}

// parseCommandOutput finds the payload in a check's stdout: the whole output as a JSON object,
// else its last line as one, else a bare number (sent as {"value": n}).
func parseCommandOutput(out []byte) (map[string]any, bool) {
	t := bytes.TrimSpace(out)
	if len(t) == 0 {
		return nil, false
	}
	var obj map[string]any
	if t[0] == '{' && json.Unmarshal(t, &obj) == nil {
		return obj, true
	}
	if i := bytes.LastIndexByte(t, '\n'); i >= 0 {
		last := bytes.TrimSpace(t[i+1:])
		if len(last) > 0 && last[0] == '{' && json.Unmarshal(last, &obj) == nil {
			return obj, true
		}
	}
	if f, err := strconv.ParseFloat(string(t), 64); err == nil {
		return map[string]any{"value": f}, true
	}
	return nil, false
}

func outputLastLine(b []byte) string {
	t := strings.TrimSpace(strings.ToValidUTF8(string(b), ""))
	if i := strings.LastIndexByte(t, '\n'); i >= 0 {
		t = strings.TrimSpace(t[i+1:])
	}
	if len(t) > 300 {
		t = t[:300]
	}
	return t
}

// runCommandCheck runs one command from the file and says how it went.
func runCommandCheck(ctx context.Context, s commandSpec, timeout time.Duration) checkResult {
	def, ok := localCommands.lookup(s.ID)
	if !ok {
		return down(fmt.Sprintf("There's no check %q in %s on this server", s.ID, checksFilePath()))
	}
	if d := time.Duration(def.TimeoutSec) * time.Second; d > 0 && d < timeout {
		timeout = d
	}
	return runCommand(ctx, def, timeout)
}

func runCommand(ctx context.Context, def commandDef, timeout time.Duration) checkResult {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, def.argv[0], def.argv[1:]...)
	killGroupOnCancel(cmd)
	cmd.Env = commandEnv(def.ID)
	cmd.Stdin = nil
	stdout := &limitBuffer{limit: maxCommandStdout}
	stderr := &limitBuffer{tail: true, limit: 4096}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	cmd.WaitDelay = 2 * time.Second
	start := time.Now()
	err := cmd.Run()
	ms := float64(time.Since(start).Microseconds()) / 1000
	code := -1
	if cmd.ProcessState != nil {
		code = cmd.ProcessState.ExitCode()
	}
	out := stdout.buf.Bytes()
	data := map[string]any{"exitCode": code}
	if p, ok := parseCommandOutput(out); ok {
		data["payload"] = p
	}
	if text := strings.TrimSpace(tailUTF8(out, maxCommandOutputText)); text != "" {
		data["output"] = text
	}
	fail := func(msg string) checkResult {
		r := down(msg)
		r.LatencyMs, r.Data = ms, data
		return r
	}
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return fail(fmt.Sprintf("%s didn't finish within %s", def.Label, timeout))
	case code == -1 && err != nil && !errors.Is(err, io.EOF):
		return fail(fmt.Sprintf("Couldn't run %s: %v", def.argv[0], err))
	case code != 0:
		msg := outputLastLine(stderr.buf.Bytes())
		if msg == "" {
			msg = outputLastLine(out)
		}
		if msg != "" {
			return fail(fmt.Sprintf("Exited with code %d: %s", code, msg))
		}
		return fail(fmt.Sprintf("Exited with code %d", code))
	}
	return up(ms, data)
}
