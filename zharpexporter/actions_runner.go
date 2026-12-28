package zharpexporter

// Runs the actions Zharp hands over in the poll reply (actionRuns) and posts each result to
// POST /agent/actions/result. Every run goes in its own goroutine so the 10-second poll never
// waits on a container that takes a minute to stop.
//
// Before anything runs, in this order (check): actions are on here; the request is signed by a
// key this agent trusts (actions_signing.go); it was signed within the last 60 s (30 s of clock
// skew allowed the other way); its request id hasn't been seen (actions_state.go, kept across
// restarts); it is for this server, workspace and host; the action exists; the target is the
// action's and in scope (actions_verify.go); the parameters are exactly the action's and valid;
// and the approval level is met, or, for a run a rule started, actions.yaml allows it and its limit
// isn't reached (actions_unattended.go). Every request is written to the local actions log
// (actions_log.go) when it arrives, and again when it is refused or finishes.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"go.opentelemetry.io/collector/consumer/consumererror"
	"go.uber.org/zap"
)

const (
	// A run that reaches the agent longer than this after Zharp queued it is refused: whoever
	// asked has moved on, and the situation it was meant for may have changed.
	maxRunAge = 2 * time.Minute
	// At most this much of a command's output is kept in memory (the last 64 KB)...
	maxCaptureBytes = 64 * 1024
	// ...and the last 4 KB of it goes to Zharp and the local log.
	maxOutputBytes    = 4 * 1024
	maxLogLines       = 20
	maxConcurrentRuns = 4
	// How long a run id is remembered so a resent run is never run twice. Longer than maxRunAge:
	// a run resent after that is refused for its age anyway.
	rememberRunsFor = 30 * time.Minute
)

// actionRun is one run in the poll reply. Only Signed is believed: the other fields are what
// older agents read, and are used here for nothing but matching the run id and the log.
type actionRun struct {
	RunID    int64           `json:"runId"`
	ActionID string          `json:"actionId"`
	Params   map[string]any  `json:"params"`
	QueuedAt string          `json:"queuedAt"`
	Signed   *signedEnvelope `json:"signed"`
}

type actionStep struct {
	At   string `json:"at"`
	Text string `json:"text"`
}

// actionResult is the body of POST /agent/actions/result.
type actionResult struct {
	Hostname   string       `json:"hostname,omitempty"`
	RunID      int64        `json:"runId"`
	Status     string       `json:"status"` // succeeded | failed | refused
	ExitCode   *int         `json:"exitCode"`
	StartedAt  string       `json:"startedAt"`
	FinishedAt string       `json:"finishedAt"`
	Steps      []actionStep `json:"steps"`
	Output     string       `json:"output"`
	LogLines   []string     `json:"logLines,omitempty"`
	// Error is the one-line reason for refused and failed runs (ActionRun.error in Zharp).
	Error string `json:"error,omitempty"`
	// Reason is a code for why a run started by a rule was refused (actions_unattended.go).
	Reason string `json:"reason,omitempty"`
	// Metrics is CPU and memory before the action and once it settled (actions_metrics.go).
	Metrics *runMetrics `json:"metrics,omitempty"`
	// Signed is this result signed with the server's own key (actions_identity.go). Zharp reads
	// the result from it; the fields above are an unsigned copy for logs.
	Signed *signedEnvelope `json:"signed,omitempty"`

	requestID string
}

// execFunc runs argv without a shell and returns its combined output: the last limit bytes when
// tail is set, otherwise the first limit bytes. exitCode is -1 when it didn't run or was killed.
type execFunc func(ctx context.Context, argv []string, tail bool, limit int) (out []byte, exitCode int, err error)

type actionRunner struct {
	reg      *actionRegistry
	logger   *zap.Logger
	hostname string
	enabled  func() bool
	exec     execFunc
	// execAs runs a macOS custom action as its run_as user (root or another account).
	execAs execAsFunc
	now    func() time.Time
	self   string
	nft    string
	// send posts one result; set by the check runner.
	send func(ctx context.Context, r actionResult) error

	// docker is the Docker Engine API; k8s finds the Kubernetes API on first use.
	docker  *dockerAPI
	k8sLoad k8sLoader
	k8sOnce sync.Once
	k8s     *k8sAPI
	k8sErr  error
	// systemd says whether this host runs systemd (service actions and the services list).
	systemd func() bool
	// blocks are the Windows Firewall or pf blocks and when they end (Windows and macOS,
	// actions_winfw.go, actions_pf.go).
	blocks *blockList
	// settle is how long to wait for a started container's first log lines.
	settle time.Duration
	// metrics reads CPU and memory around a run; metricsSettle is how long after it the second
	// reading waits (actions_metrics.go).
	metrics       metricsReader
	metricsSettle time.Duration

	// This server's own key pair, which signs results (actions_identity.go).
	keyFile string
	key     *agentKey
	keyErr  string
	keyAt   time.Time

	// pinned are the signing keys this agent trusts from its build or config; pinErr says why
	// there are none usable.
	pinned map[string]ed25519.PublicKey
	pinErr string
	state  *actionsState
	log    *actionsLog
	keyFP  string

	mu      sync.Mutex
	seen    map[int64]time.Time
	pending []actionResult
	slots   chan struct{}
	// Who this agent is, from the poll reply; the workspace is pinned per API key (actions_state.go).
	serverID, workspaceID int64
	identErr              string

	services   []serviceInfo
	servicesAt time.Time

	// The cluster's deployments, listed in the background (actions_workloads.go).
	workloads     []workloadInfo
	workloadsAt   time.Time
	workloadsBusy bool
	// Deployments seen with a pod on this node (DaemonSet agents), kept so one scaled to 0 from here stays listed.
	seenOnNode map[string]bool
}

func newActionRunner(cfg *Config, logger *zap.Logger, hostname string) *actionRunner {
	a := &actionRunner{
		reg: newActionRegistry(cfg.ActionsFile), logger: logger, hostname: hostname,
		enabled: ActionsEnabled, exec: runArgv, execAs: runArgvAs, now: time.Now,
		self: SelfPath(), nft: NftPath(),
		docker: newDockerAPI(), k8sLoad: loadK8s, systemd: hasSystemd, settle: 2 * time.Second,
		metricsSettle: defaultMetricsSettle,
		keyFile:       cfg.ActionsKeyFile,
		seen:          map[int64]time.Time{},
		slots:         make(chan struct{}, maxConcurrentRuns),
		keyFP:         apiKeyFingerprint(cfg.APIKey),
	}
	src := strings.TrimSpace(cfg.ActionsPublicKey)
	if src == "" {
		src = ZharpActionsPublicKeys
	}
	keys, err := parsePublicKeys(src)
	switch {
	case err != nil:
		a.pinErr = "actions_public_key is not a base64 32-byte Ed25519 key"
	case len(keys) == 0:
		a.pinErr = "this agent has no Zharp signing key to check requests with (actions_public_key in its config)"
	default:
		a.pinned = keys
	}
	stateFile, logFile := cfg.ActionsStateFile, cfg.ActionsLogFile
	if runtime.GOOS == "linux" || onWindows || onMac {
		if a.keyFile == "" {
			a.keyFile = DefaultActionsKeyFile
		}
		if stateFile == "" {
			stateFile = DefaultActionsStateFile
		}
		if logFile == "" {
			logFile = DefaultActionsLogFile
		}
	}
	if onWindows || onMac {
		a.blocks = newBlockList(DefaultActionsBlocksFile)
		// The key, the state and the log: Administrators and SYSTEM (root on macOS) only, before
		// anything is read.
		if a.enabled() {
			if err := securePrivateDir(ActionsStateDir); err != nil {
				logger.Warn("actions: can't close the actions state folder to everyone but the server's administrators", zap.String("dir", ActionsStateDir), zap.Error(err))
			}
		}
	}
	a.state = newActionsState(stateFile, logger)
	a.log = newActionsLog(logFile, logger)
	a.metrics = a.readMetrics
	return a
}

// setIdentity takes the server and workspace Zharp says this agent is (the poll reply's
// `agent`). The workspace is pinned to the API key the first time: a later reply naming another
// workspace for the same key isn't believed, and runs are refused until that is sorted out.
func (a *actionRunner) setIdentity(serverID, workspaceID int64) {
	if serverID <= 0 || workspaceID <= 0 {
		return
	}
	pinned := a.state.pinWorkspace(a.keyFP, workspaceID)
	a.mu.Lock()
	defer a.mu.Unlock()
	a.serverID, a.workspaceID, a.identErr = serverID, pinned, ""
	if pinned != workspaceID {
		a.identErr = fmt.Sprintf("Zharp said this agent is in workspace %d, but its API key was first used in workspace %d", workspaceID, pinned)
		a.logger.Error("actions: " + a.identErr + "; refusing actions")
	}
}

func (a *actionRunner) identity() (int64, int64, string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.serverID, a.workspaceID, a.identErr
}

// applyRotations takes in key-rotation messages from the poll reply.
func (a *actionRunner) applyRotations(envs []signedEnvelope) {
	for _, env := range envs {
		changed, err := a.state.applyRotation(a.pinned, env, a.now())
		if err != nil {
			a.logger.Debug("actions: key rotation not applied", zap.String("keyId", safeKeyID(env.KeyID)), zap.Error(err))
			continue
		}
		if changed {
			a.logger.Info("actions: Zharp's signing key rotated", zap.String("signedBy", safeKeyID(env.KeyID)))
		}
	}
}

// block is the actions block for the next poll. actions.yaml and the services are re-read every
// minute; the server's public key goes with it (made now if there is none yet).
func (a *actionRunner) block() actionsBlock {
	enabled := a.enabled()
	if !enabled {
		return a.reg.block(false)
	}
	now := a.now()
	a.reg.reload(now)
	b := a.reg.block(true)
	k := a.serverKey()
	a.mu.Lock()
	keyErr := a.keyErr
	a.mu.Unlock()
	if k != nil {
		b.PublicKey, b.KeyID = k.publicB64(), k.id
	} else if keyErr != "" {
		msg := "This server's key: " + keyErr
		if b.Error != nil {
			msg = *b.Error + "; " + msg
		}
		b.Error = &msg
	}
	b.Services = a.currentServices(now)
	b.Workloads = a.currentWorkloads(now)
	// Only what can run here: no Reboot or services in a container, no Kubernetes without a cluster.
	b.List = runnableHere(b.List, b.Workloads != nil)
	return b
}

// serverKey loads (or makes) this server's key pair; a failure is retried a minute later.
func (a *actionRunner) serverKey() *agentKey {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.key != nil || a.keyFile == "" {
		return a.key
	}
	if !a.keyAt.IsZero() && a.now().Sub(a.keyAt) < time.Minute {
		return nil
	}
	a.keyAt = a.now()
	k, created, err := LoadOrCreateAgentKey(a.keyFile)
	if err != nil {
		a.keyErr = err.Error()
		a.logger.Warn("actions: no key to sign results with; Zharp refuses them once it has pinned one", zap.Error(err))
		return nil
	}
	if created {
		a.logger.Info("actions: made this server's key pair", zap.String("keyId", k.id))
	}
	a.key, a.keyErr = k, ""
	return k
}

// currentServices is the systemd services list, refreshed every minute.
func (a *actionRunner) currentServices(now time.Time) []serviceInfo {
	a.mu.Lock()
	fresh := !a.servicesAt.IsZero() && now.Sub(a.servicesAt) < servicesEvery
	list := a.services
	a.mu.Unlock()
	if fresh {
		return list
	}
	list = a.listServices()
	a.mu.Lock()
	a.services, a.servicesAt = list, now
	a.mu.Unlock()
	return list
}

// serviceListed: the unit is one the agent reports.
func (a *actionRunner) serviceListed(unit string) bool {
	for _, s := range a.currentServices(a.now()) {
		if s.Name == unit {
			return true
		}
	}
	return false
}

// accept starts the runs from a poll reply. A run id already seen is skipped.
func (a *actionRunner) accept(ctx context.Context, runs []actionRun) {
	now := a.now()
	a.mu.Lock()
	for id, at := range a.seen {
		if now.Sub(at) > rememberRunsFor {
			delete(a.seen, id)
		}
	}
	var fresh []actionRun
	for _, r := range runs {
		if _, dup := a.seen[r.RunID]; dup {
			continue
		}
		a.seen[r.RunID] = now
		fresh = append(fresh, r)
	}
	a.mu.Unlock()
	for _, r := range fresh {
		e := actionsLogEntry{At: stamp(now), Event: "received", RunID: r.RunID, Action: r.ActionID}
		if r.Signed != nil {
			e.KeyID = safeKeyID(r.Signed.KeyID)
		}
		a.log.write(e)
	}
	for _, r := range fresh {
		go func(r actionRun) {
			a.slots <- struct{}{}
			defer func() { <-a.slots }()
			res := a.execute(r)
			a.deliver(ctx, res)
		}(r)
	}
}

func (a *actionRunner) deliver(ctx context.Context, res actionResult) {
	res.Hostname = a.hostname
	// Signed once, so a retry sends the same bytes.
	if k := a.serverKey(); k != nil {
		serverID, workspaceID, _ := a.identity()
		if env, err := k.signResult(res, serverID, workspaceID, a.now()); err == nil {
			res.Signed = env
		}
	}
	if a.sent(ctx, res) {
		return
	}
	a.mu.Lock()
	if len(a.pending) < 100 {
		a.pending = append(a.pending, res)
	}
	a.mu.Unlock()
}

// sent posts a result. A 4xx answer counts as done: sending it again won't change it.
func (a *actionRunner) sent(ctx context.Context, r actionResult) bool {
	if a.send == nil {
		return false
	}
	err := a.send(ctx, r)
	if err != nil && consumererror.IsPermanent(err) {
		a.logger.Warn("Zharp didn't accept an action result", zap.Int64("runId", r.RunID), zap.Error(err))
		return true
	}
	return err == nil
}

// flush retries results that couldn't be posted.
func (a *actionRunner) flush(ctx context.Context) {
	a.mu.Lock()
	batch := a.pending
	a.pending = nil
	a.mu.Unlock()
	for i, r := range batch {
		if !a.sent(ctx, r) {
			a.mu.Lock()
			a.pending = append(batch[i:], a.pending...)
			a.mu.Unlock()
			return
		}
	}
}

// checked is what check found: the action, its validated parameters and the signed request
// (zero until the signature has been verified).
type checked struct {
	def    actionDef
	params actionParams
	req    signedRun
	signed bool
	// rule is what started the run without a person; reason is the code when it was refused.
	rule   *signedRule
	reason string
}

// check decides whether a run may go ahead, in the order the security model sets. A non-empty
// refusal means it may not.
func (a *actionRunner) check(r actionRun) (checked, string) {
	var c checked
	if !actionsSupported() {
		return c, "Actions run on Linux, Windows and macOS servers only"
	}
	if !a.enabled() {
		return c, "Actions are turned off on this server (" + actionsEnableHint() + ")"
	}
	now := a.now()

	// The signature.
	if a.pinErr != "" {
		return c, "Not run: " + a.pinErr
	}
	payload, err := verifyEnvelope(a.state.trustedKeys(a.pinned, now), runContext, r.Signed)
	if err != nil {
		return c, "Not run: " + err.Error()
	}
	s, err := parseSignedRun(payload)
	if err != nil {
		return c, "Not run: " + err.Error()
	}
	c.req, c.signed = s, true
	if s.RunID != r.RunID {
		return c, "Not run: the signed request is for another run"
	}

	// Fresh.
	issued, err := time.Parse(time.RFC3339Nano, s.IssuedAt)
	if err != nil {
		return c, "Not run: the signed request has no valid issuedAt"
	}
	if age := now.Sub(issued); age > maxSignedAge {
		return c, fmt.Sprintf("Not run: it was signed %s ago; requests older than 60 s are not run", age.Round(time.Second))
	} else if -age > maxClockSkew {
		return c, fmt.Sprintf("Not run: it was signed %s in the future (this server's clock may be off by more than 30 s)", (-age).Round(time.Second))
	}
	queued, err := time.Parse(time.RFC3339Nano, s.QueuedAt)
	if err != nil {
		return c, "The run has no valid queue time"
	}
	if age := now.Sub(queued); age > maxRunAge {
		return c, fmt.Sprintf("It reached the agent %s after it was queued; runs older than 2 minutes are not run", age.Round(time.Second))
	}

	// Not a replay. Recorded now, so a copy is refused whatever happens to this one.
	if !a.state.markRequest(s.RequestID, now) {
		return c, "Not run: this request was received before (a replay)"
	}

	// For this agent.
	serverID, workspaceID, identErr := a.identity()
	switch {
	case identErr != "":
		return c, "Not run: " + identErr
	case serverID == 0 || workspaceID == 0:
		return c, "Not run: Zharp hasn't told this agent which server it is yet"
	case s.ServerID != serverID:
		return c, fmt.Sprintf("Not run: the request is for server #%d, and this is server #%d", s.ServerID, serverID)
	case s.WorkspaceID != workspaceID:
		return c, fmt.Sprintf("Not run: the request is for workspace %d, and this agent is in workspace %d", s.WorkspaceID, workspaceID)
	case s.Hostname != a.hostname:
		return c, fmt.Sprintf("Not run: the request is for host %q, and this is %q", s.Hostname, a.hostname)
	}

	// Started by a rule instead of approved by a person: the rule is complete, and the action is one
	// that may. actions.yaml is read again now, so an entry taken out counts at once.
	byRule := s.Approval == approvalRule || hasRule(s.Rule)
	if byRule {
		rule, err := parseSignedRule(s, now)
		c.rule = rule
		if err != nil {
			c.reason = reasonBadRule
			return c, "Not run without asking: " + err.Error()
		}
		if !unattendedClass(s.Action) {
			c.reason = reasonLocked
			return c, fmt.Sprintf("Not run without asking: %s always needs a person's approval", shorten(s.Action))
		}
		a.reg.reread(now)
	}

	// The action exists.
	def, ok := a.reg.lookup(s.Action)
	if !ok {
		return c, fmt.Sprintf("This server has no action %q", s.Action)
	}
	c.def = def

	// The target is the action's, and in scope.
	scope, scoped := a.reg.targets()
	if err := checkTarget(def, s.Params, s.Target, scope, scoped); err != nil {
		return c, "Target not allowed: " + err.Error()
	}

	// The parameters: only the action's, each valid.
	if err := checkParamNames(def, s.Params); err != nil {
		return c, "Bad parameters: " + err.Error()
	}
	p, err := validateParams(def, s.Params)
	if err != nil {
		return c, "Bad parameters: " + err.Error()
	}
	c.params = p
	if def.Builtin && def.Target == targetService {
		if why := protectedService(p.Name, strings.TrimSuffix(def.ID, "-service")); why != "" {
			return c, "Target not allowed: " + why
		}
		if !a.serviceListed(p.Name) {
			return c, fmt.Sprintf("Target not allowed: %s is not one of the services this agent reports", p.Name)
		}
	}

	// The approval level, or what this server lets a rule do. Last: a rule run that passes is counted.
	if byRule {
		if reason, why := a.checkRule(def, p, s, c.rule, now); reason != "" {
			c.reason = reason
			return c, "Not run without asking: " + why
		}
		return c, ""
	}
	if err := checkApproval(def, s); err != nil {
		return c, "Approval not met: " + err.Error()
	}
	return c, ""
}

func stamp(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }

func (a *actionRunner) execute(r actionRun) actionResult {
	start := a.now()
	res := actionResult{RunID: r.RunID, StartedAt: stamp(start), Steps: []actionStep{}}
	step := func(at time.Time, text string) { res.Steps = append(res.Steps, actionStep{At: stamp(at), Text: text}) }

	c, refusal := a.check(r)
	entry := actionsLogEntry{RunID: r.RunID, Action: r.ActionID}
	if r.Signed != nil {
		entry.KeyID = safeKeyID(r.Signed.KeyID)
	}
	if c.signed {
		s := c.req
		entry.RequestID, entry.Action, entry.Params, entry.Approval = s.RequestID, s.Action, s.Params, s.Approval
		entry.Target, entry.RequestedBy, entry.ApprovedBy = &s.Target, s.RequestedBy, s.ApprovedBy
		entry.Rule = ruleForLog(s.Rule)
	}
	// CPU and memory before the action (set once it has passed its checks) and after it settled.
	var metrics *runMetrics
	var metricsName string
	finish := func(status, errMsg string) actionResult {
		if metrics != nil {
			if status == "succeeded" {
				if a.metricsSettle > 0 {
					time.Sleep(a.metricsSettle)
				}
				mctx, mcancel := context.WithTimeout(context.Background(), 15*time.Second)
				if after, ok := a.metrics(mctx, metrics.Scope, metricsName); ok {
					metrics.After = &after
				}
				mcancel()
			}
			res.Metrics = metrics
		}
		res.Status, res.Error = status, errMsg
		res.FinishedAt = stamp(a.now())
		e := entry
		e.At, e.Event, e.Status, e.Error, e.ExitCode = res.FinishedAt, "result", status, errMsg, res.ExitCode
		e.StartedAt, e.FinishedAt, e.Output = res.StartedAt, res.FinishedAt, res.Output
		if status == "refused" {
			e.Event, e.StartedAt, e.Output = "refused", "", ""
		}
		a.log.write(e)
		return res
	}

	if refusal != "" {
		step(start, "Refused: "+refusal)
		a.logger.Info("action refused", zap.Int64("runId", r.RunID), zap.String("action", entry.Action), zap.String("reason", refusal))
		res.Reason, entry.Reason = c.reason, c.reason
		return finish("refused", refusal)
	}
	def, p := c.def, c.params
	res.requestID = c.req.RequestID
	a.logger.Info("running action", zap.Int64("runId", r.RunID), zap.String("action", def.ID))
	if c.rule != nil {
		// On the server's record before it starts: nobody here approved it.
		e := entry
		e.At, e.Event = stamp(a.now()), "accepted"
		a.log.write(e)
	}

	if scope, name := metricsScope(def, p); scope != "" && a.metrics != nil {
		mctx, mcancel := context.WithTimeout(context.Background(), 15*time.Second)
		if before, ok := a.metrics(mctx, scope, name); ok {
			metrics, metricsName = &runMetrics{Scope: scope, Before: before}, name
		}
		mcancel()
	}

	container := def.Builtin && def.Target == targetContainer
	kube := def.Builtin && (def.Target == targetDeployment || def.Target == targetPod)
	service := def.Builtin && def.Target == targetService
	timeout := def.timeout()

	var before *dockerInspect
	if container {
		ictx, icancel := context.WithTimeout(context.Background(), 10*time.Second)
		before, _ = a.docker.inspect(ictx, p.Name)
		icancel()
		if !p.HasGrace && (def.ID == "restart-container" || def.ID == "stop-container") {
			p.Grace = 10
			if before != nil && before.Config.StopTimeout != nil && *before.Config.StopTimeout >= 0 && *before.Config.StopTimeout <= maxGrace {
				p.Grace = *before.Config.StopTimeout
			}
		}
		// Docker waits the whole grace period before SIGKILL: give it that and a margin.
		if g := time.Duration(p.Grace+30) * time.Second; (def.ID == "restart-container" || def.ID == "stop-container") && g > timeout {
			timeout = g
		}
	}

	// Run against a context of its own: an agent restart mid-way must not kill a half-done stop.
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	timedOut := func() actionResult {
		step(a.now(), fmt.Sprintf("Timed out after %d s", int(timeout/time.Second)))
		return finish("failed", fmt.Sprintf("Timed out after %d s", int(timeout/time.Second)))
	}

	switch {
	case container:
		return a.runContainer(ctx, def, p, before, &res, step, finish, timedOut)
	case kube:
		step(a.now(), "Running "+def.Command)
		a.k8sOnce.Do(func() { a.k8s, a.k8sErr = a.k8sLoad() })
		if a.k8sErr != nil {
			step(a.now(), "Failed: "+a.k8sErr.Error())
			return finish("failed", a.k8sErr.Error())
		}
		if err := a.k8s.k8sOp(ctx, def.ID, p.Namespace, p.Name, a.now()); err != nil {
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return timedOut()
			}
			step(a.now(), "Failed: "+err.Error())
			return finish("failed", err.Error())
		}
		zero := 0
		res.ExitCode = &zero
		step(a.now(), doneText(def, p))
		return finish("succeeded", "")
	}

	if service && onWindows {
		return a.runWindowsService(ctx, def, p, &res, step, finish, timedOut)
	}
	if service && onMac {
		return a.runMacService(ctx, def, p, &res, step, finish, timedOut)
	}
	if onMac && def.Builtin && (def.ID == "block-ips" || def.ID == "unblock-ips") && a.blocks != nil {
		return a.runMacBlock(ctx, def, p, &res, step, finish, timedOut)
	}
	if fw := a.firewallLock(def); fw != nil {
		defer fw.Unlock()
	}
	argv, err := buildArgv(def, p, a.self, a.nft)
	if err != nil {
		step(start, "Refused: "+err.Error())
		return finish("refused", err.Error())
	}
	if service {
		step(a.now(), map[string]string{"restart-service": "Restarting ", "stop-service": "Stopping ", "start-service": "Starting "}[def.ID]+p.Name)
	} else {
		step(a.now(), "Running "+def.Command)
	}

	ran := a.now()
	var out []byte
	var code int
	var runErr error
	if onMac && !def.Builtin {
		// The agent is root: it switches to run_as itself, with a clean environment.
		out, code, runErr = a.execAs(ctx, def.RunAs, argv, true, maxCaptureBytes)
	} else {
		out, code, runErr = a.exec(ctx, argv, true, maxCaptureBytes)
	}
	res.Output = tailUTF8(out, maxOutputBytes)
	if code >= 0 {
		res.ExitCode = &code
	}
	if runErr != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return timedOut()
		}
		msg := lastOutputLine(res.Output)
		if msg == "" {
			msg = runErr.Error()
		}
		if code >= 0 {
			step(a.now(), fmt.Sprintf("Failed (exit %d): %s", code, msg))
		} else {
			step(a.now(), "Failed: "+msg)
		}
		return finish("failed", msg)
	}
	if service {
		st := a.serviceState(ctx, p.Name)
		if st != "" {
			step(a.now(), "Now "+st)
		}
		if def.ID != "stop-service" {
			res.LogLines = a.serviceLogLines(p.Name, ran)
			if strings.HasPrefix(st, "failed") {
				return finish("failed", p.Name+" failed to start")
			}
		}
		return finish("succeeded", "")
	}
	if err := a.recordBlocks(def, p); err != nil {
		msg := "The firewall changed, but the agent couldn't note when the blocks end (" + err.Error() + "); see Get-NetFirewallRule -Group " + FirewallGroup
		step(a.now(), msg)
		return finish("failed", msg)
	}
	step(a.now(), doneText(def, p))
	return finish("succeeded", "")
}

// runContainer runs a container built-in through the Docker Engine API and reports what Docker
// says happened, at the times it happened.
func (a *actionRunner) runContainer(ctx context.Context, def actionDef, p actionParams, before *dockerInspect, res *actionResult,
	step func(time.Time, string), finish func(string, string) actionResult, timedOut func() actionResult) actionResult {
	if (def.ID == "stop-container" || def.ID == "kill-container") && ownContainer(before) {
		msg := p.Name + " is the Zharp agent's own container: stopping it would cut Zharp off from this server. Stop it on the server instead."
		step(a.now(), msg)
		return finish("refused", msg)
	}
	switch def.ID {
	case "restart-container", "stop-container":
		step(a.now(), fmt.Sprintf("Sent %s to %s (SIGKILL after %d s)", stopSignal(before), p.Name, p.Grace))
	case "kill-container":
		step(a.now(), "Sent SIGKILL to "+p.Name)
	default:
		step(a.now(), "Starting "+p.Name)
	}
	ran := a.now()
	note, err := a.docker.containerOp(ctx, def.ID, p.Name, p.Grace)
	if err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return timedOut()
		}
		step(a.now(), "Failed: "+err.Error())
		return finish("failed", err.Error())
	}
	zero := 0
	res.ExitCode = &zero
	if note != "" {
		step(a.now(), note)
		return finish("succeeded", "")
	}
	after, _ := a.docker.inspect(ctx, p.Name)
	if def.ID != "start-container" {
		stopped := a.now()
		if after != nil {
			if t, ok := dockerTime(after.State.FinishedAt); ok && !t.Before(ran.Add(-time.Second)) {
				stopped = t
			}
		}
		step(stopped, "Stopped after "+humanSecs(stopped.Sub(ran)))
	}
	if def.ID == "restart-container" || def.ID == "start-container" {
		startedAt := a.now()
		if after != nil {
			if t, ok := dockerTime(after.State.StartedAt); ok {
				startedAt = t
			}
		}
		step(startedAt, "Started")
		failed := ""
		if after != nil && after.hasHealthcheck() {
			failed = a.waitHealthy(ctx, p.Name, step)
		} else {
			// Give it a moment to write its first lines.
			select {
			case <-ctx.Done():
			case <-time.After(a.settle):
			}
		}
		res.LogLines = a.firstLogLines(p.Name, startedAt)
		if failed != "" {
			return finish("failed", failed)
		}
	}
	return finish("succeeded", "")
}

func doneText(def actionDef, p actionParams) string {
	switch def.ID {
	case "block-ips":
		until := "until removed"
		if p.BlockHours > 0 {
			until = fmt.Sprintf("for %d hours", p.BlockHours)
			if p.BlockHours == 1 {
				until = "for 1 hour"
			}
		}
		if len(p.IPs) == 1 {
			return "Blocked " + p.IPs[0] + " " + until
		}
		return fmt.Sprintf("Blocked %d addresses %s", len(p.IPs), until)
	case "unblock-ips":
		if len(p.IPs) == 1 {
			return "Unblocked " + p.IPs[0]
		}
		return fmt.Sprintf("Unblocked %d addresses", len(p.IPs))
	case "isolate-server":
		return "Isolated: only SSH, DNS and Zharp traffic are allowed"
	case "release-isolation":
		return "Released from isolation"
	case "reboot-server":
		return "Reboot scheduled: the server goes down within a minute and comes back on its own"
	case "restart-deployment":
		return "Rollout restarted"
	case "delete-pod":
		return "Pod deleted"
	case "scale-to-zero":
		return "Scaled to 0"
	}
	return "Finished"
}

// waitHealthy polls the container's health check until it settles or the action's time runs
// out. It returns a failure reason when the container reports unhealthy.
func (a *actionRunner) waitHealthy(ctx context.Context, name string, step func(time.Time, string)) string {
	for {
		in, err := a.docker.inspect(ctx, name)
		if err == nil && in.State.Health != nil {
			switch in.State.Health.Status {
			case "healthy":
				step(a.now(), "Healthy")
				return ""
			case "unhealthy":
				step(a.now(), "Unhealthy")
				return "The container's health check reports unhealthy"
			}
		}
		select {
		case <-ctx.Done():
			step(a.now(), "Health check still starting")
			return ""
		case <-time.After(time.Second):
		}
	}
}

func (a *actionRunner) firstLogLines(name string, since time.Time) []string {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := a.docker.logs(ctx, name, since.Add(-time.Second))
	if err != nil && len(out) == 0 {
		return nil
	}
	return firstLines(out)
}

// firstLines are the first non-empty lines of some output, each cut at 500 bytes.
func firstLines(out []byte) []string {
	var lines []string
	for _, l := range strings.Split(strings.ReplaceAll(string(out), "\r\n", "\n"), "\n") {
		if strings.TrimSpace(l) == "" {
			continue
		}
		if len(l) > 500 {
			l = strings.ToValidUTF8(l[:500], "")
		}
		lines = append(lines, l)
		if len(lines) == maxLogLines {
			break
		}
	}
	return lines
}

// dockerInspect is the part of Docker's container inspect the runner reads.
type dockerInspect struct {
	ID     string `json:"Id"`
	Config struct {
		Hostname    string `json:"Hostname"`
		StopTimeout *int   `json:"StopTimeout"`
		StopSignal  string `json:"StopSignal"`
		Healthcheck *struct {
			Test []string `json:"Test"`
		} `json:"Healthcheck"`
	} `json:"Config"`
	State struct {
		Status     string `json:"Status"`
		StartedAt  string `json:"StartedAt"`
		FinishedAt string `json:"FinishedAt"`
		Health     *struct {
			Status string `json:"Status"`
		} `json:"Health"`
	} `json:"State"`
}

func (d *dockerInspect) hasHealthcheck() bool {
	if d.Config.Healthcheck == nil || len(d.Config.Healthcheck.Test) == 0 {
		return d.State.Health != nil
	}
	return d.Config.Healthcheck.Test[0] != "NONE"
}

func stopSignal(d *dockerInspect) string {
	if d != nil && d.Config.StopSignal != "" {
		s := strings.ToUpper(d.Config.StopSignal)
		if !strings.HasPrefix(s, "SIG") && !isDigits(s) {
			s = "SIG" + s
		}
		return s
	}
	return "SIGTERM"
}

func isDigits(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return s != ""
}

// dockerTime parses docker's timestamps; its zero time means "never".
func dockerTime(s string) (time.Time, bool) {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil || t.Year() < 2000 {
		return time.Time{}, false
	}
	return t, true
}

func humanSecs(d time.Duration) string {
	if d < time.Second {
		return "under a second"
	}
	return fmt.Sprintf("%d s", int(d.Round(time.Second)/time.Second))
}

func lastOutputLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	l := strings.TrimSpace(lines[len(lines)-1])
	if len(l) > 300 {
		l = strings.ToValidUTF8(l[:300], "")
	}
	return l
}

// tailUTF8 is the last n bytes of b, starting on a whole character.
func tailUTF8(b []byte, n int) string {
	if len(b) > n {
		b = b[len(b)-n:]
		for len(b) > 0 && !utf8.RuneStart(b[0]) {
			b = b[1:]
		}
	}
	return strings.ToValidUTF8(string(b), "")
}

// limitBuffer keeps the first limit bytes, or the last limit bytes when tail is set.
type limitBuffer struct {
	tail  bool
	limit int
	buf   bytes.Buffer
}

func (l *limitBuffer) Write(p []byte) (int, error) {
	n := len(p)
	if !l.tail {
		if room := l.limit - l.buf.Len(); room > 0 {
			if len(p) > room {
				p = p[:room]
			}
			l.buf.Write(p)
		}
		return n, nil
	}
	l.buf.Write(p)
	if over := l.buf.Len() - l.limit; over > 0 {
		l.buf.Next(over)
		rest := append([]byte(nil), l.buf.Bytes()...)
		l.buf.Reset()
		l.buf.Write(rest)
	}
	return n, nil
}

// runArgv runs argv directly (exec, never a shell) with stdin closed.
func runArgv(ctx context.Context, argv []string, tail bool, limit int) ([]byte, int, error) {
	if len(argv) == 0 {
		return nil, -1, errors.New("empty command")
	}
	return runCmd(exec.CommandContext(ctx, argv[0], argv[1:]...), tail, limit)
}

// runCmd runs a prepared command in its own process group, keeping its output.
func runCmd(cmd *exec.Cmd, tail bool, limit int) ([]byte, int, error) {
	out := &limitBuffer{tail: tail, limit: limit}
	cmd.Stdout, cmd.Stderr = out, out
	cmd.WaitDelay = 2 * time.Second
	err := runGroup(cmd)
	code := -1
	if cmd.ProcessState != nil {
		code = cmd.ProcessState.ExitCode()
	}
	// The command succeeded, but something it started in the background (shutdown -r +1 waits
	// there for its minute) still holds its output open: that's not a failure.
	if code == 0 && errors.Is(err, exec.ErrWaitDelay) {
		err = nil
	}
	return out.buf.Bytes(), code, err
}

// execAsFunc runs argv as runAs (root, or an account looked up on the server); otherwise as execFunc.
type execAsFunc func(ctx context.Context, runAs string, argv []string, tail bool, limit int) ([]byte, int, error)

// runArgvAs runs a custom action as its run_as user, from /, with a minimal environment (none of
// the agent's: its API key stays with it), in its own process group, killed whole at the timeout.
func runArgvAs(ctx context.Context, runAs string, argv []string, tail bool, limit int) ([]byte, int, error) {
	if len(argv) == 0 {
		return nil, -1, errors.New("empty command")
	}
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	name, home := "root", "/var/root"
	if runAs != "root" {
		u, err := lookupMacUser(runAs)
		if err != nil {
			if runAs == ActionsUser {
				return nil, -1, fmt.Errorf("the %s user doesn't exist on this Mac (sudo zharp-collector actions enable creates it)", ActionsUser)
			}
			return nil, -1, fmt.Errorf("run_as %s: no such user on this Mac", runAs)
		}
		if u.Uid == "0" {
			return nil, -1, fmt.Errorf("run_as %s is root; write run_as: root to mean that", runAs)
		}
		if err := runAsUser(cmd, u); err != nil {
			return nil, -1, err
		}
		name, home = u.Username, "/"
	}
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin", "HOME=" + home, "USER=" + name, "LOGNAME=" + name, "LANG=en_US.UTF-8"}
	return runCmd(cmd, tail, limit)
}
