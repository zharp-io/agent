package zharpexporter

// Actions and approvals, agent side (zharp-backend-data/docs/actions-approvals.md).
//
// People run a small set of named actions on this server from Zharp: restart, stop, start or
// kill a container, restart a Kubernetes deployment, delete a pod, scale to 0, block IPs,
// isolate the server and release it, plus custom ones from /etc/zharp/actions.yaml. Zharp sends
// an action id and typed parameters, never a command: the agent looks the id up in its own list,
// fills the parameters into placeholders it defines after validating them, runs the result with
// exec (never a shell) and reports back. Off unless the server's owner turned it on with
// `sudo zharp-collector actions enable` (or ZHARP_ACTIONS=1 at install).
//
// Linux only for now: everywhere else the agent advertises enabled:false and refuses every run.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

// Where `zharp-collector actions enable` puts things. Root-owned, readable by the agent's user.
const (
	ActionsDir     = "/etc/zharp"
	ActionsFile    = ActionsDir + "/actions.yaml"
	ActionsMarker  = ActionsDir + "/actions.enabled"
	IsolateFile    = ActionsDir + "/isolate.nft"
	BlockFile      = ActionsDir + "/block.nft"
	ActionsSudoers = "/etc/sudoers.d/zharp-actions"

	// IsolateTable is the nftables table isolate.nft creates and release-isolation deletes.
	IsolateTable = "zharp_isolate"
	// BlockTable holds the deny sets block-ips adds to (deny for IPv4, deny6 for IPv6).
	BlockTable = "zharp"
)

const (
	actionsReloadEvery = time.Minute
	maxCustomTimeout   = 10 * time.Minute
	defaultCustomTO    = 60 * time.Second
)

// actionDef is one action this agent can run, as advertised to Zharp.
type actionDef struct {
	ID         string `json:"id"`
	Label      string `json:"label"`
	Builtin    bool   `json:"builtin"`
	Target     string `json:"target"`
	Command    string `json:"command"`
	RunAs      string `json:"runAs"`
	TimeoutSec int    `json:"timeoutSec"`
	Approval   string `json:"approval"`
	Icon       string `json:"icon,omitempty"`
	// Params are a custom action's declared {placeholders}, in the file's order; the dashboard
	// asks for a value for each. Built-ins take fixed params (actions_verify.go).
	Params []paramDef `json:"params,omitempty"`

	// argv is a custom action's command, placeholders unfilled. Built-ins build theirs from params.
	argv []string
}

func (a actionDef) timeout() time.Duration { return time.Duration(a.TimeoutSec) * time.Second }

// Target kinds of the built-ins. Custom actions say "server" or "container:<name>".
const (
	targetContainer  = "container"
	targetDeployment = "k8s-deployment"
	targetPod        = "k8s-pod"
	targetServer     = "server"
	targetService    = "service"
)

// builtinActions is the table in the spec. Command is the advertised description; containers go
// through the Docker Engine API on its socket and Kubernetes through its API (actions_docker.go,
// actions_k8s.go), systemd through systemctl via the root helper (actions_systemd.go), the
// firewall through nft. Nothing is built from a string.
var builtinActions = []actionDef{
	{ID: "restart-container", Label: "Restart container", Target: targetContainer, Command: "Docker API: POST /containers/<name>/restart?t=<grace> (SIGTERM, SIGKILL after the grace period)", RunAs: AgentRunAs, TimeoutSec: 60, Approval: "none"},
	{ID: "stop-container", Label: "Stop container", Target: targetContainer, Command: "Docker API: POST /containers/<name>/stop?t=<grace> (SIGTERM, SIGKILL after the grace period)", RunAs: AgentRunAs, TimeoutSec: 60, Approval: "none"},
	{ID: "start-container", Label: "Start container", Target: targetContainer, Command: "Docker API: POST /containers/<name>/start", RunAs: AgentRunAs, TimeoutSec: 30, Approval: "none"},
	{ID: "kill-container", Label: "Kill container", Target: targetContainer, Command: "Docker API: POST /containers/<name>/kill?signal=SIGKILL", RunAs: AgentRunAs, TimeoutSec: 10, Approval: "admins"},
	{ID: "restart-deployment", Label: "Restart deployment", Target: targetDeployment, Command: "Kubernetes API: PATCH deployment <ns>/<name> (rollout restart)", RunAs: AgentRunAs, TimeoutSec: 60, Approval: "none"},
	{ID: "delete-pod", Label: "Delete pod", Target: targetPod, Command: "Kubernetes API: DELETE pod <ns>/<name>", RunAs: AgentRunAs, TimeoutSec: 30, Approval: "none"},
	{ID: "scale-to-zero", Label: "Scale to 0", Target: targetDeployment, Command: "Kubernetes API: PATCH deployment <ns>/<name>/scale replicas=0", RunAs: AgentRunAs, TimeoutSec: 30, Approval: "admins"},
	{ID: "restart-service", Label: "Restart service", Target: targetService, Command: "systemctl restart <unit>", RunAs: "root", TimeoutSec: 90, Approval: "none"},
	{ID: "stop-service", Label: "Stop service", Target: targetService, Command: "systemctl stop <unit>", RunAs: "root", TimeoutSec: 90, Approval: "none"},
	{ID: "start-service", Label: "Start service", Target: targetService, Command: "systemctl start <unit>", RunAs: "root", TimeoutSec: 90, Approval: "none"},
	{ID: "block-ips", Label: "Block IPs", Target: targetServer, Command: "nft add element inet zharp deny { <ips> timeout <hours>h } (24 hours unless hours is set; 0 = until removed)", RunAs: "root", TimeoutSec: 15, Approval: "admins"},
	{ID: "unblock-ips", Label: "Unblock IPs", Target: targetServer, Command: "nft delete element inet zharp deny { <ips> }", RunAs: "root", TimeoutSec: 15, Approval: "none"},
	{ID: "isolate-server", Label: "Isolate server", Target: targetServer, Command: "nft -f /etc/zharp/isolate.nft", RunAs: "root", TimeoutSec: 15, Approval: "second-person"},
	{ID: "release-isolation", Label: "Release from isolation", Target: targetServer, Command: "nft delete table inet zharp_isolate", RunAs: "root", TimeoutSec: 15, Approval: "none"},
	{ID: "reboot-server", Label: "Reboot server", Target: targetServer, Command: "systemctl reboot, 15 s after the result is sent (shutdown -r +1 without systemd)", RunAs: "root", TimeoutSec: 30, Approval: "second-person"},
}

func init() {
	for i := range builtinActions {
		builtinActions[i].Builtin = true
	}
}

// actionsSupported: Linux only for now (docker/kubectl/nft and sudoers). Windows and macOS
// agents advertise enabled:false.
// A variable so tests on other systems can run the Linux paths.
var actionsSupported = func() bool { return runtime.GOOS == "linux" }

// ActionsEnabled says whether this server's owner allowed actions: ZHARP_ACTIONS=1 in the
// agent's environment, or the marker `zharp-collector actions enable` writes.
func ActionsEnabled() bool {
	if !actionsSupported() {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(os.Getenv("ZHARP_ACTIONS"))) {
	case "1", "true", "yes", "on":
		return true
	}
	_, err := os.Stat(ActionsMarker)
	return err == nil
}

// customAction is one entry of actions.yaml.
type customAction struct {
	ID       string    `yaml:"id"`
	Label    string    `yaml:"label"`
	Run      yaml.Node `yaml:"run"`
	RunAs    string    `yaml:"run_as"`
	Timeout  yaml.Node `yaml:"timeout"`
	Approval string    `yaml:"approval"`
	Target   string    `yaml:"target"`
	Icon     string    `yaml:"icon"`
	Params   yaml.Node `yaml:"params"`
}

var (
	customIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,62}$`)
	iconRe     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	// run_as names a system user (zharp, zharp-actions, root, or another account on the server).
	runAsRe = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	// Characters a shell would treat specially. The command runs without one, so they would be
	// passed through literally, which is never what someone writing them meant.
	shellChars = "|&;<>()$`\\\"'*?[]{}~!#\n"
)

// Who custom actions run as. ActionsUser is the default: an unprivileged account of its own
// with no shell, no home and no groups, made by `actions enable` and install.sh. AgentRunAs is
// the agent's own user (in the docker group, so root-equivalent on a Docker host): only when an
// action really needs Docker. Anything else (root or a named account) goes through the root
// helper, which re-reads the root-owned actions.yaml and switches to that user itself.
const (
	ActionsUser = "zharp-actions"
	AgentRunAs  = "zharp"
	// AgentUser is the account the agent's service runs as.
	AgentUser = "zharp-collector"
)

// parseActionsYAML reads actions.yaml: a list of actions, or a mapping with `actions:` (and
// optionally `enabled: false`, which offers none). Bad entries are skipped and described in the
// returned errors; the rest are usable. An empty file (or one with only comments) is no actions.
func parseActionsYAML(data []byte) ([]actionDef, []string) {
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, []string{"actions.yaml: " + err.Error()}
	}
	var entries []customAction
	if len(doc.Content) > 0 {
		root := doc.Content[0]
		var err error
		switch root.Kind {
		case yaml.SequenceNode:
			err = root.Decode(&entries)
		case yaml.MappingNode:
			for i := 0; i < len(root.Content); i += 2 {
				if k := root.Content[i].Value; k != "enabled" && k != "actions" {
					return nil, []string{fmt.Sprintf("actions.yaml: must be a list of actions, or actions: with a list (%q is not a setting)", k)}
				}
			}
			var wrapped struct {
				Enabled *bool          `yaml:"enabled"`
				Actions []customAction `yaml:"actions"`
			}
			err = root.Decode(&wrapped)
			if wrapped.Enabled != nil && !*wrapped.Enabled {
				return nil, nil
			}
			entries = wrapped.Actions
		default:
			if !(root.Kind == yaml.ScalarNode && root.Tag == "!!null") {
				err = errors.New("must be a list of actions")
			}
		}
		if err != nil {
			return nil, []string{"actions.yaml: " + err.Error()}
		}
	}
	builtin := map[string]bool{}
	for _, b := range builtinActions {
		builtin[b.ID] = true
	}
	seen := map[string]bool{}
	var out []actionDef
	var errs []string
	for i, e := range entries {
		name := fmt.Sprintf("entry %d", i+1)
		if e.ID != "" {
			name = fmt.Sprintf("entry %d (%s)", i+1, e.ID)
		}
		def, err := validateCustom(e)
		if err == nil && builtin[def.ID] {
			err = errors.New("id is a built-in action")
		}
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

func validateCustom(e customAction) (actionDef, error) {
	d := actionDef{ID: strings.TrimSpace(e.ID), Label: strings.TrimSpace(e.Label), Icon: strings.TrimSpace(e.Icon)}
	if !customIDRe.MatchString(d.ID) {
		return d, errors.New("id must match ^[a-z0-9][a-z0-9-]{1,62}$")
	}
	if d.Label == "" {
		return d, errors.New("label is missing")
	}
	if len(d.Label) > 80 {
		return d, errors.New("label is longer than 80 characters")
	}
	params, err := parseParamDecls(e.Params)
	if err != nil {
		return d, err
	}
	d.Params = params
	argv, err := parseRun(e.Run, params)
	if err != nil {
		return d, err
	}
	d.argv = argv
	d.Command = strings.Join(argv, " ")
	switch r := strings.TrimSpace(e.RunAs); {
	case r == "":
		d.RunAs = ActionsUser
	case r == AgentUser:
		d.RunAs = AgentRunAs
	case runAsRe.MatchString(r):
		d.RunAs = r
	default:
		return d, fmt.Errorf("run_as must be a user name (zharp-actions, zharp, root or another account), not %q", e.RunAs)
	}
	to, err := parseTimeout(e.Timeout)
	if err != nil {
		return d, err
	}
	d.TimeoutSec = int(to / time.Second)
	switch e.Approval {
	case "":
		d.Approval = "none"
	case "none", "admins", "second-person":
		d.Approval = e.Approval
	default:
		return d, fmt.Errorf("approval must be none, admins or second-person, not %q", e.Approval)
	}
	switch t := strings.TrimSpace(e.Target); {
	case t == "" || t == targetServer:
		d.Target = targetServer
	case strings.HasPrefix(t, "container:") && containerNameRe.MatchString(strings.TrimPrefix(t, "container:")):
		d.Target = t
	default:
		return d, fmt.Errorf("target must be server or container:<name>, not %q", e.Target)
	}
	if d.Icon != "" && !iconRe.MatchString(d.Icon) {
		return d, fmt.Errorf("icon %q is not a lucide icon name", d.Icon)
	}
	return d, nil
}

// parseRun reads `run`: one line split on spaces (no quotes, so no shell characters), or a list
// of arguments. Either way it may hold {param} placeholders, each a declared param, never in the
// program itself, and every declared param must be used.
func parseRun(n yaml.Node, params []paramDef) ([]string, error) {
	var argv []string
	switch n.Kind {
	case 0:
		return nil, errors.New("run is missing")
	case yaml.ScalarNode:
		run := strings.TrimSpace(n.Value)
		if run == "" {
			return nil, errors.New("run is missing")
		}
		if strings.ContainsAny(placeholderRe.ReplaceAllString(run, ""), shellChars) {
			return nil, errors.New("run is split on spaces and runs without a shell: quotes, pipes, redirects and variables are not supported (give run as a list of arguments, or put it in a script)")
		}
		argv = strings.Fields(run)
	case yaml.SequenceNode:
		if len(n.Content) == 0 {
			return nil, errors.New("run is missing")
		}
		for _, c := range n.Content {
			if c.Kind != yaml.ScalarNode {
				return nil, errors.New("run must be a list of plain arguments")
			}
			if strings.ContainsAny(c.Value, "\x00\n\r") {
				return nil, errors.New("run's arguments can't hold line breaks")
			}
			argv = append(argv, c.Value)
		}
		if strings.TrimSpace(argv[0]) == "" {
			return nil, errors.New("run's first argument (the program) is empty")
		}
	default:
		return nil, errors.New("run must be a line or a list of arguments")
	}
	if len(argv) > 64 {
		return nil, errors.New("run has more than 64 arguments")
	}
	declared := map[string]bool{}
	for _, p := range params {
		declared[p.Name] = true
	}
	used := map[string]bool{}
	for i, a := range argv {
		for _, m := range placeholderRe.FindAllStringSubmatch(a, -1) {
			if !declared[m[1]] {
				return nil, fmt.Errorf("run uses {%s}, which is not in params", m[1])
			}
			if i == 0 {
				return nil, errors.New("the program (run's first argument) can't be a placeholder")
			}
			used[m[1]] = true
		}
		if strings.ContainsAny(placeholderRe.ReplaceAllString(a, ""), "{}") {
			return nil, fmt.Errorf("run's argument %q has a { or } that isn't a {param} placeholder", a)
		}
	}
	for _, p := range params {
		if !used[p.Name] {
			return nil, fmt.Errorf("param %s is declared but run doesn't use {%s}", p.Name, p.Name)
		}
	}
	return argv, nil
}

// parseTimeout reads "60s", "5m" or a number of seconds. Missing is 60 s; at most 10 minutes.
func parseTimeout(n yaml.Node) (time.Duration, error) {
	v := strings.TrimSpace(n.Value)
	if n.Kind == 0 || v == "" {
		return defaultCustomTO, nil
	}
	var d time.Duration
	if secs, err := strconv.Atoi(v); err == nil {
		d = time.Duration(secs) * time.Second
	} else if d, err = time.ParseDuration(v); err != nil {
		return 0, fmt.Errorf("timeout %q is not a duration like 60s or 5m", v)
	}
	if d < time.Second {
		return 0, fmt.Errorf("timeout %q is under a second", v)
	}
	if d > maxCustomTimeout {
		return 0, fmt.Errorf("timeout %q is over the 10m maximum", v)
	}
	return d.Truncate(time.Second), nil
}

// actionsBlock is what the agent advertises with every poll.
type actionsBlock struct {
	Enabled bool        `json:"enabled"`
	Version string      `json:"version"`
	File    string      `json:"file"`
	ReadAt  *string     `json:"readAt"`
	Error   *string     `json:"error"`
	List    []actionDef `json:"list"`
	// PublicKey is this server's own Ed25519 key (raw, base64) that signs every result it posts;
	// Zharp pins it the first time it sees it (actions_identity.go). KeyID is its id.
	PublicKey string `json:"publicKey,omitempty"`
	KeyID     string `json:"keyId,omitempty"`
	// Services are the systemd services the service actions can act on (actions_systemd.go).
	Services []serviceInfo `json:"services,omitempty"`
	// Workloads are the Kubernetes deployments the Kubernetes actions can act on (actions_workloads.go).
	Workloads []workloadInfo `json:"workloads,omitempty"`
}

// actionRegistry is the built-ins plus actions.yaml, and the optional actions-targets list,
// re-read every minute.
type actionRegistry struct {
	file      string
	scopeFile string

	mu     sync.Mutex
	custom []actionDef
	errMsg string
	readAt time.Time
	// scope is actions-targets' patterns; scoped says the file exists (no file: every target).
	scope  []string
	scoped bool
}

func newActionRegistry(file string) *actionRegistry {
	if file == "" {
		file = ActionsFile
	}
	scope := ActionsTargetsFile
	if file != ActionsFile {
		// A custom actions file (tests, development) looks for its targets list next to it.
		scope = filepath.Join(filepath.Dir(file), "actions-targets")
	}
	return &actionRegistry{file: file, scopeFile: scope}
}

// targets is the actions-targets list and whether there is one.
func (r *actionRegistry) targets() ([]string, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.scope...), r.scoped
}

// reload re-reads actions.yaml when a minute has passed since the last read.
func (r *actionRegistry) reload(now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.readAt.IsZero() && now.Sub(r.readAt) < actionsReloadEvery {
		return
	}
	r.readAt = now
	data, err := os.ReadFile(r.file)
	switch {
	case errors.Is(err, os.ErrNotExist):
		r.custom, r.errMsg = nil, ""
	case err != nil:
		// Unreadable: keep the last good list rather than dropping actions people rely on.
		r.errMsg = "actions.yaml: " + err.Error()
	default:
		defs, errs := parseActionsYAML(data)
		r.custom, r.errMsg = defs, strings.Join(errs, "; ")
	}
	scope, err := os.ReadFile(r.scopeFile)
	switch {
	case errors.Is(err, os.ErrNotExist):
		r.scope, r.scoped = nil, false
	case err != nil:
		// Unreadable: allow nothing rather than everything.
		r.scope, r.scoped = nil, true
		r.errMsg = joinErr(r.errMsg, "actions-targets: "+err.Error())
	default:
		pats, errs := parseTargetsFile(scope)
		r.scope, r.scoped = pats, true
		r.errMsg = joinErr(r.errMsg, strings.Join(errs, "; "))
	}
}

func joinErr(a, b string) string {
	switch {
	case a == "":
		return b
	case b == "":
		return a
	}
	return a + "; " + b
}

// lookup finds an action by id: built-ins first, then actions.yaml.
func (r *actionRegistry) lookup(id string) (actionDef, bool) {
	for _, b := range builtinActions {
		if b.ID == id {
			return b, true
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, c := range r.custom {
		if c.ID == id {
			return c, true
		}
	}
	return actionDef{}, false
}

// block is the advertised state. Disabled agents still say which file they would read, but
// list nothing.
func (r *actionRegistry) block(enabled bool) actionsBlock {
	b := actionsBlock{Enabled: enabled, Version: AgentVersion, File: r.file, List: []actionDef{}}
	if !enabled {
		return b
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.readAt.IsZero() {
		at := r.readAt.UTC().Format(time.RFC3339)
		b.ReadAt = &at
	}
	if r.errMsg != "" {
		msg := r.errMsg
		b.Error = &msg
	}
	b.List = append(append(b.List, builtinActions...), r.custom...)
	return b
}

// ActionsYAMLExample is what `actions enable` writes when there's no actions.yaml yet.
const ActionsYAMLExample = `# Custom actions people can run on this server from Zharp.
# The agent re-reads this file every minute. Entries with mistakes are skipped and the reason
# shows in Zharp. Commands run without a shell: "run" is a list of arguments (or one line split
# on spaces). A {name} placeholder is filled with a value someone picks in Zharp, only if it is
# declared under params and the value passes its type or list; never through a shell.
#
# - id: restart-worker               # ^[a-z0-9][a-z0-9-]{1,62}$
#   label: Restart queue worker
#   run: ["/usr/bin/systemctl", "restart", "worker@{instance}"]
#   params:
#     instance: { type: enum, values: ["1", "2", "3"] }   # enum | string (pattern:) | int (min:, max:)
#   run_as: root                     # zharp-actions (default, no privileges) | zharp (the agent's
#                                    # user, has Docker) | root | another account on this server
#   timeout: 60s                     # at most 10m
#   approval: none                   # none | admins | second-person
#   target: server                   # server | container:<name> (which row menu shows it)
#   icon: list-restart               # optional lucide icon name
`
