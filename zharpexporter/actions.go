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
// Linux, Windows and macOS. On Windows the agent runs as LocalSystem and does the root actions
// itself: services through the Service Control Manager, Block IPs with Windows Firewall rules,
// reboot with shutdown.exe, custom actions from %ProgramData%\Zharp\actions.yaml
// (actions_windows.go). On macOS it runs as root (a LaunchDaemon) and does them itself too:
// daemons in /Library/LaunchDaemons through launchctl (actions_launchd.go), Block IPs in a pf
// anchor (actions_pf.go), reboot with shutdown -r +1, custom actions from /etc/zharp/actions.yaml.
// Isolate server stays Linux-only.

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

// Where `zharp-collector actions enable` puts the Linux-only files: the firewall rules the root
// actions load and the sudoers entry. Root-owned, readable by the agent's user. ActionsDir,
// ActionsFile and ActionsMarker are in actions_paths_*.go (Windows keeps them in ProgramData).
const (
	IsolateFile    = "/etc/zharp/isolate.nft"
	BlockFile      = "/etc/zharp/block.nft"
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

// onWindows picks the Windows built-ins and rules (actions_windows.go), onMac the macOS ones
// (actions_launchd.go, actions_pf.go). Variables so the shared tests can describe the Linux agent
// on any system, and the Windows and macOS tests their own.
var (
	onWindows = runtime.GOOS == "windows"
	onMac     = runtime.GOOS == "darwin"
)

// SystemRunAs is who everything runs as on Windows: the agent's own account.
const SystemRunAs = "LocalSystem"

// MacRunAs is who the built-ins run as on macOS: the agent's LaunchDaemon runs as root.
const MacRunAs = "root"

// builtinActions is the table in the spec, for this system (builtinsFor).
var builtinActions = builtinsFor(runtime.GOOS)

// builtinsFor is the table in the spec. Command is the advertised description and says what
// really runs; containers go through the Docker Engine API on its socket (a named pipe on
// Windows) and Kubernetes through its API (actions_docker.go, actions_k8s.go). On Linux systemd
// goes through systemctl via the root helper (actions_systemd.go) and the firewall through nft;
// on Windows services go through the Service Control Manager, the firewall through Windows
// Firewall rules in the Zharp group (actions_winfw.go), and there is no Isolate server. On macOS
// (goos "darwin") daemons go through launchctl, the firewall through a pf anchor, and there is no
// Isolate server either. Nothing is built from a string.
func builtinsFor(goos string) []actionDef {
	windows, mac := goos == "windows", goos == "darwin"
	containers := "Docker API"
	switch {
	case windows:
		containers = `Docker API (\\.\pipe\docker_engine)`
	case mac:
		containers = "Docker API (/var/run/docker.sock, or Docker Desktop's socket for the signed-in user)"
	}
	list := []actionDef{
		{ID: "restart-container", Label: "Restart container", Target: targetContainer, Command: containers + ": POST /containers/<name>/restart?t=<grace> (SIGTERM, SIGKILL after the grace period)", RunAs: AgentRunAs, TimeoutSec: 60, Approval: "none"},
		{ID: "stop-container", Label: "Stop container", Target: targetContainer, Command: containers + ": POST /containers/<name>/stop?t=<grace> (SIGTERM, SIGKILL after the grace period)", RunAs: AgentRunAs, TimeoutSec: 60, Approval: "none"},
		{ID: "start-container", Label: "Start container", Target: targetContainer, Command: containers + ": POST /containers/<name>/start", RunAs: AgentRunAs, TimeoutSec: 30, Approval: "none"},
		{ID: "kill-container", Label: "Kill container", Target: targetContainer, Command: containers + ": POST /containers/<name>/kill?signal=SIGKILL", RunAs: AgentRunAs, TimeoutSec: 10, Approval: "admins"},
		{ID: "restart-deployment", Label: "Restart deployment", Target: targetDeployment, Command: "Kubernetes API: PATCH deployment <ns>/<name> (rollout restart)", RunAs: AgentRunAs, TimeoutSec: 60, Approval: "none"},
		{ID: "delete-pod", Label: "Delete pod", Target: targetPod, Command: "Kubernetes API: DELETE pod <ns>/<name>", RunAs: AgentRunAs, TimeoutSec: 30, Approval: "none"},
		{ID: "scale-to-zero", Label: "Scale to 0", Target: targetDeployment, Command: "Kubernetes API: PATCH deployment <ns>/<name>/scale replicas=0", RunAs: AgentRunAs, TimeoutSec: 30, Approval: "admins"},
	}
	if windows {
		list = append(list,
			actionDef{ID: "restart-service", Label: "Restart service", Target: targetService, Command: "Service Control Manager: stop <service>, wait until it has stopped, start it, wait until it runs", RunAs: SystemRunAs, TimeoutSec: 90, Approval: "none"},
			actionDef{ID: "stop-service", Label: "Stop service", Target: targetService, Command: "Service Control Manager: stop <service>, wait until it has stopped", RunAs: SystemRunAs, TimeoutSec: 90, Approval: "none"},
			actionDef{ID: "start-service", Label: "Start service", Target: targetService, Command: "Service Control Manager: start <service>, wait until it runs", RunAs: SystemRunAs, TimeoutSec: 90, Approval: "none"},
			actionDef{ID: "block-ips", Label: "Block IPs", Target: targetServer, Command: "powershell New-NetFirewallRule -Group Zharp -Name Zharp-Block-<ip> -Direction Inbound -Action Block -RemoteAddress <ip>, one rule per address (24 hours unless hours is set, then the agent removes it; 0 = until removed)", RunAs: SystemRunAs, TimeoutSec: 60, Approval: "admins"},
			actionDef{ID: "unblock-ips", Label: "Unblock IPs", Target: targetServer, Command: "powershell Remove-NetFirewallRule -Name Zharp-Block-<ip>, for each address", RunAs: SystemRunAs, TimeoutSec: 60, Approval: "none"},
			actionDef{ID: "reboot-server", Label: "Reboot server", Target: targetServer, Command: `shutdown /r /t 15 /c "Reboot asked for from Zharp" (15 s after the result is sent)`, RunAs: SystemRunAs, TimeoutSec: 30, Approval: "second-person"},
		)
	} else if mac {
		list = append(list,
			actionDef{ID: "restart-service", Label: "Restart service", Target: targetService, Command: "launchctl kickstart -k system/<label> (a daemon from /Library/LaunchDaemons; launchctl bootstrap first if it isn't loaded)", RunAs: MacRunAs, TimeoutSec: 90, Approval: "none"},
			actionDef{ID: "stop-service", Label: "Stop service", Target: targetService, Command: "launchctl bootout system/<label> (unloaded until Start service or the next boot)", RunAs: MacRunAs, TimeoutSec: 90, Approval: "none"},
			actionDef{ID: "start-service", Label: "Start service", Target: targetService, Command: "launchctl bootstrap system /Library/LaunchDaemons/<plist>, then launchctl kickstart system/<label>", RunAs: MacRunAs, TimeoutSec: 90, Approval: "none"},
			actionDef{ID: "block-ips", Label: "Block IPs", Target: targetServer, Command: "pfctl -a " + PfAnchor + " -t " + PfTable + " -T add <ips> (rules in " + PfRulesFile + "; pf turned on with pfctl -E if it is off; 24 hours unless hours is set, then the agent removes them; 0 = until removed)", RunAs: MacRunAs, TimeoutSec: 30, Approval: "admins"},
			actionDef{ID: "unblock-ips", Label: "Unblock IPs", Target: targetServer, Command: "pfctl -a " + PfAnchor + " -t " + PfTable + " -T delete <ips>", RunAs: MacRunAs, TimeoutSec: 30, Approval: "none"},
			actionDef{ID: "reboot-server", Label: "Reboot server", Target: targetServer, Command: `shutdown -r +1 "Reboot asked for from Zharp" (a minute after the result is sent)`, RunAs: MacRunAs, TimeoutSec: 30, Approval: "second-person"},
		)
	} else {
		list = append(list,
			actionDef{ID: "restart-service", Label: "Restart service", Target: targetService, Command: "systemctl restart <unit>", RunAs: "root", TimeoutSec: 90, Approval: "none"},
			actionDef{ID: "stop-service", Label: "Stop service", Target: targetService, Command: "systemctl stop <unit>", RunAs: "root", TimeoutSec: 90, Approval: "none"},
			actionDef{ID: "start-service", Label: "Start service", Target: targetService, Command: "systemctl start <unit>", RunAs: "root", TimeoutSec: 90, Approval: "none"},
			actionDef{ID: "block-ips", Label: "Block IPs", Target: targetServer, Command: "nft add element inet zharp deny { <ips> timeout <hours>h } (24 hours unless hours is set; 0 = until removed)", RunAs: "root", TimeoutSec: 15, Approval: "admins"},
			actionDef{ID: "unblock-ips", Label: "Unblock IPs", Target: targetServer, Command: "nft delete element inet zharp deny { <ips> }", RunAs: "root", TimeoutSec: 15, Approval: "none"},
			actionDef{ID: "isolate-server", Label: "Isolate server", Target: targetServer, Command: "nft -f " + IsolateFile, RunAs: "root", TimeoutSec: 15, Approval: "second-person"},
			actionDef{ID: "release-isolation", Label: "Release from isolation", Target: targetServer, Command: "nft delete table inet " + IsolateTable, RunAs: "root", TimeoutSec: 15, Approval: "none"},
			actionDef{ID: "reboot-server", Label: "Reboot server", Target: targetServer, Command: "systemctl reboot, 15 s after the result is sent (shutdown -r +1 without systemd)", RunAs: "root", TimeoutSec: 30, Approval: "second-person"},
		)
	}
	for i := range list {
		list[i].Builtin = true
		if windows && list[i].RunAs == AgentRunAs {
			list[i].RunAs = SystemRunAs
		}
		if mac && list[i].RunAs == AgentRunAs {
			list[i].RunAs = MacRunAs
		}
	}
	return list
}

// actionsSupported: Linux, Windows and macOS. A variable so tests on other systems can run these
// paths.
var actionsSupported = func() bool {
	return runtime.GOOS == "linux" || runtime.GOOS == "windows" || runtime.GOOS == "darwin"
}

// actionsFileTrusted refuses the marker, actions.yaml or actions-targets when someone other than
// the server's administrators could have written it. On Windows the agent runs everything as
// LocalSystem and users can create files under ProgramData, so it checks (Administrators or
// SYSTEM own it, only they may write it); on macOS the agent runs as root, so the files must be
// owned by root and writable by nobody else; on Linux root owns /etc/zharp and the root helper
// re-checks actions.yaml itself (actions_owner_*.go). A variable so tests can use their own files.
var actionsFileTrusted = checkActionsFileTrusted

// actionsEnableHint is how to turn actions on, for refusals.
func actionsEnableHint() string {
	if onWindows {
		return "zharp-collector actions enable, in PowerShell as Administrator"
	}
	return "sudo zharp-collector actions enable"
}

// ActionsEnabled says whether this server's owner allowed actions: ZHARP_ACTIONS=1 in the
// agent's environment, or the marker `zharp-collector actions enable` writes (one only the
// server's administrators could have written).
func ActionsEnabled() bool {
	if !actionsSupported() {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(os.Getenv("ZHARP_ACTIONS"))) {
	case "1", "true", "yes", "on":
		return true
	}
	if _, err := os.Stat(ActionsMarker); err != nil {
		return false
	}
	return actionsFileTrusted(ActionsMarker) == nil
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
)

// shellChars are characters a shell would treat specially. The command runs without one, so they
// would be passed through literally, which is never what someone writing them meant. A backslash
// is only special on Linux: on Windows it is how paths are written.
func shellChars() string {
	if onWindows {
		return "|&;<>()$`\"'*?[]{}~!#\n"
	}
	return "|&;<>()$`\\\"'*?[]{}~!#\n"
}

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
// optionally `enabled: false`, which offers none, and `unattended:`). Bad entries are skipped and described in the
// returned errors; the rest are usable. An empty file (or one with only comments) is no actions.
func parseActionsYAML(data []byte) ([]actionDef, []string) {
	defs, errs, _ := parseActionsFile(data)
	return defs, errs
}

// parseActionsFile is parseActionsYAML with the `unattended` list a mapping may also hold
// (actions_unattended.go). A file that can't be read as a whole allows nothing unattended.
func parseActionsFile(data []byte) ([]actionDef, []string, unattendedList) {
	var none unattendedList
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, []string{"actions.yaml: " + err.Error()}, none
	}
	var entries []customAction
	var unattended *yaml.Node
	if len(doc.Content) > 0 {
		root := doc.Content[0]
		var err error
		switch root.Kind {
		case yaml.SequenceNode:
			err = root.Decode(&entries)
		case yaml.MappingNode:
			for i := 0; i < len(root.Content); i += 2 {
				switch k := root.Content[i].Value; k {
				case "enabled", "actions":
				case "unattended":
					unattended = root.Content[i+1]
				default:
					return nil, []string{fmt.Sprintf("actions.yaml: must be a list of actions, or actions: with a list (%q is not a setting)", k)}, none
				}
			}
			var wrapped struct {
				Enabled *bool          `yaml:"enabled"`
				Actions []customAction `yaml:"actions"`
			}
			err = root.Decode(&wrapped)
			if wrapped.Enabled != nil && !*wrapped.Enabled {
				return nil, nil, none
			}
			entries = wrapped.Actions
		default:
			if !(root.Kind == yaml.ScalarNode && root.Tag == "!!null") {
				err = errors.New("must be a list of actions")
			}
		}
		if err != nil {
			return nil, []string{"actions.yaml: " + err.Error()}, none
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
	return out, errs, parseUnattended(unattended, out)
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
	case onMac:
		switch {
		case r == "":
			d.RunAs = ActionsUser
		case r == AgentUser || r == AgentRunAs:
			return d, fmt.Errorf("run_as %q: on macOS the agent runs as root; write run_as: root, or leave run_as out to run as %s", e.RunAs, ActionsUser)
		case runAsRe.MatchString(r):
			d.RunAs = r
		default:
			return d, fmt.Errorf("run_as must be a user name (zharp-actions, root or another account), not %q", e.RunAs)
		}
	case onWindows:
		if err := checkWindowsProgram(argv); err != nil {
			return d, err
		}
		if r != "" && !strings.EqualFold(r, SystemRunAs) && !strings.EqualFold(r, "SYSTEM") {
			return d, fmt.Errorf("run_as %q: on Windows custom actions run as LocalSystem, the agent's own account (leave run_as out)", e.RunAs)
		}
		d.RunAs = SystemRunAs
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
		if strings.ContainsAny(placeholderRe.ReplaceAllString(run, ""), shellChars()) {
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
	// Unattended is what may run without a person here, and actions.yaml's fingerprint
	// (actions_unattended.go).
	Unattended unattendedBlock `json:"unattended"`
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
	// unattended is actions.yaml's list of what may run without a person; sha its fingerprint.
	unattended unattendedList
	sha        string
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

// reread reads actions.yaml now, however recently it was read.
func (r *actionRegistry) reread(now time.Time) {
	r.mu.Lock()
	r.readAt = time.Time{}
	r.mu.Unlock()
	r.reload(now)
}

// reload re-reads actions.yaml when a minute has passed since the last read.
func (r *actionRegistry) reload(now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.readAt.IsZero() && now.Sub(r.readAt) < actionsReloadEvery {
		return
	}
	r.readAt = now
	// What may run without a person never outlives the file that says so.
	r.unattended, r.sha = unattendedList{}, ""
	data, err := os.ReadFile(r.file)
	switch {
	case errors.Is(err, os.ErrNotExist):
		r.custom, r.errMsg = nil, ""
	case err != nil:
		// Unreadable: keep the last good list rather than dropping actions people rely on.
		r.errMsg = "actions.yaml: " + err.Error()
	default:
		r.sha = fileSha256(data)
		if err := actionsFileTrusted(r.file); err != nil {
			// Someone other than the server's administrators could have written it: offer none of it.
			r.custom, r.errMsg = nil, "actions.yaml: "+err.Error()
			break
		}
		defs, errs, unattended := parseActionsFile(data)
		if len(unattended.entries) > 0 {
			if err := unattendedFileTrusted(r.file); err != nil {
				unattended = unattended.distrust(err)
			}
		}
		for _, i := range unattended.invalid {
			errs = append(errs, i.String())
		}
		r.custom, r.errMsg, r.unattended = defs, strings.Join(errs, "; "), unattended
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
		if err := actionsFileTrusted(r.scopeFile); err != nil {
			// Not the administrators' list: allow nothing rather than what it says.
			r.scope, r.scoped = nil, true
			r.errMsg = joinErr(r.errMsg, "actions-targets: "+err.Error())
			break
		}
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
	b := actionsBlock{Enabled: enabled, Version: AgentVersion, File: r.file, List: []actionDef{}, Unattended: newUnattendedBlock(unattendedList{}, "")}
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
	b.Unattended = newUnattendedBlock(r.unattended, r.sha)
	return b
}

// ActionsYAMLExample is what `actions enable` writes when there's no actions.yaml yet.
const ActionsYAMLExample = `# Custom actions people can run on this server from Zharp.
# The agent re-reads this file every minute. Entries with mistakes are skipped and the reason
# shows in Zharp. Commands run without a shell: "run" is a list of arguments (or one line split
# on spaces). A {name} placeholder is filled with a value someone picks in Zharp, only if it is
# declared under params and the value passes its type or list; never through a shell.
#
# actions:
#   - id: restart-worker               # ^[a-z0-9][a-z0-9-]{1,62}$
#     label: Restart queue worker
#     run: ["/usr/bin/systemctl", "restart", "worker@{instance}"]
#     params:
#       instance: { type: enum, values: ["1", "2", "3"] }   # enum | string (pattern:) | int (min:, max:)
#     run_as: root                     # zharp-actions (default, no privileges) | zharp (the agent's
#                                      # user, has Docker) | root | another account on this server
#     timeout: 60s                     # at most 10m
#     approval: none                   # none | admins | second-person
#     target: server                   # server | container:<name> (which row menu shows it)
#     icon: list-restart               # optional lucide icon name
#
# What Zharp may run here WITHOUT a person approving it. Off unless listed, and an Owner or Admin
# also has to turn it on in Zharp. Only restart-*, start-container, start-service and delete-pod
# can be listed. Name every target exactly (no wildcards) and give a limit; an entry with a
# mistake is left out. Update every agent that reads this file first: agents before 1.14 don't
# know "unattended" and then ignore the whole file.
#
# unattended:
#   - action: restart-container
#     targets: ["checkout-worker"]
#     max_per_hour: 1                  # and/or max_per_day
`

// ActionsYAMLExampleWindows is the Windows counterpart (%ProgramData%\Zharp\actions.yaml).
const ActionsYAMLExampleWindows = `# Custom actions people can run on this server from Zharp.
# The agent re-reads this file every minute. Entries with mistakes are skipped and the reason
# shows in Zharp. Only Administrators and SYSTEM may change this file: the agent ignores it
# otherwise. Commands run without a shell, as LocalSystem (the agent's own account; run_as is not
# supported on Windows). "run" is a list of arguments (or one line split on spaces) and starts
# with the full path of an .exe, or with powershell -NoProfile -NonInteractive. A {name}
# placeholder is filled with a value someone picks in Zharp, only if it is declared under params
# and the value passes its type or list. Inside a PowerShell -Command, keep string patterns to
# plain characters: PowerShell reads the value as part of its script.
#
# actions:
#   - id: restart-app-pool             # ^[a-z0-9][a-z0-9-]{1,62}$
#     label: Recycle app pool
#     run: ["powershell", "-NoProfile", "-NonInteractive", "-Command", "Restart-WebAppPool -Name {pool}"]
#     params:
#       pool: { type: enum, values: ["Default", "Api"] }   # enum | string (pattern:) | int (min:, max:)
#     timeout: 60s                     # at most 10m
#     approval: none                   # none | admins | second-person
#     target: server                   # server | container:<name> (which row menu shows it)
#     icon: list-restart               # optional lucide icon name
#
# What Zharp may run here WITHOUT a person approving it. Off unless listed, and an Owner or Admin
# also has to turn it on in Zharp. Only restart-*, start-container, start-service and delete-pod
# can be listed. Name every target exactly (no wildcards) and give a limit; an entry with a
# mistake is left out. Update every agent that reads this file first: agents before 1.14 don't
# know "unattended" and then ignore the whole file.
#
# unattended:
#   - action: restart-service
#     targets: ["W3SVC"]
#     max_per_hour: 1                  # and/or max_per_day
`

// ActionsYAMLExampleMac is the macOS counterpart (/etc/zharp/actions.yaml, owned by root).
const ActionsYAMLExampleMac = `# Custom actions people can run on this Mac from Zharp.
# The agent re-reads this file every minute. Entries with mistakes are skipped and the reason
# shows in Zharp. The agent runs as root, so it ignores this file unless root owns it and nobody
# else can write to it (sudo chown root:wheel, sudo chmod 644). Commands run without a shell:
# "run" is a list of arguments (or one line split on spaces). A {name} placeholder is filled with
# a value someone picks in Zharp, only if it is declared under params and the value passes its
# type or list; never through a shell. A run that times out is ended with everything it started.
#
# actions:
#   - id: restart-worker               # ^[a-z0-9][a-z0-9-]{1,62}$
#     label: Restart queue worker
#     run: ["/bin/launchctl", "kickstart", "-k", "system/com.example.worker{instance}"]
#     params:
#       instance: { type: enum, values: ["1", "2", "3"] }   # enum | string (pattern:) | int (min:, max:)
#     run_as: root                     # zharp-actions (default, no privileges) | root | another
#                                      # account on this Mac
#     timeout: 60s                     # at most 10m
#     approval: none                   # none | admins | second-person
#     target: server                   # server | container:<name> (which row menu shows it)
#     icon: list-restart               # optional lucide icon name
#
# What Zharp may run here WITHOUT a person approving it. Off unless listed, and an Owner or Admin
# also has to turn it on in Zharp. Only restart-*, start-container, start-service and delete-pod
# can be listed. Name every target exactly (no wildcards) and give a limit; an entry with a
# mistake is left out. Update every agent that reads this file first: agents before 1.14 don't
# know "unattended" and then ignore the whole file.
#
# unattended:
#   - action: restart-service
#     targets: ["com.example.worker"]
#     max_per_hour: 1                  # and/or max_per_day
`

// checkWindowsProgram: on Windows a custom action's program is an .exe given by its full path, or
// PowerShell (powershell or pwsh) told not to load profiles or ask anything.
func checkWindowsProgram(argv []string) error {
	prog := argv[0]
	base := strings.ToLower(prog[strings.LastIndexAny(prog, `\/`)+1:])
	switch strings.TrimSuffix(base, ".exe") {
	case "powershell", "pwsh":
		var noProfile, nonInteractive bool
		for _, a := range argv[1:] {
			switch strings.ToLower(a) {
			case "-noprofile", "-nop":
				noProfile = true
			case "-noninteractive", "-noni":
				nonInteractive = true
			}
		}
		if !noProfile || !nonInteractive {
			return fmt.Errorf("run: %s needs -NoProfile -NonInteractive (no profile scripts, no prompts)", prog)
		}
		return nil
	}
	if !windowsAbsPath(prog) || !strings.HasSuffix(base, ".exe") {
		return fmt.Errorf("run: on Windows the program is an .exe's full path (C:\\...\\tool.exe) or powershell -NoProfile -NonInteractive, not %q", prog)
	}
	return nil
}

// windowsAbsPath: C:\... (a drive letter and a backslash or slash).
func windowsAbsPath(p string) bool {
	return len(p) > 3 && (p[0]|0x20 >= 'a' && p[0]|0x20 <= 'z') && p[1] == ':' && (p[2] == '\\' || p[2] == '/')
}

// SecurePrivateDir is securePrivateDir for `zharp-collector actions enable` (Windows and macOS).
func SecurePrivateDir(dir string) error { return securePrivateDir(dir) }

// ActionsFileTrusted is checkActionsFileTrusted for `zharp-collector actions status`.
func ActionsFileTrusted(path string) error { return checkActionsFileTrusted(path) }
