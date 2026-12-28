package zharpexporter

// Actions that may run without a person's approval. Two sides have to agree: this server's own
// actions.yaml lists the action, its exact targets and how often, and an Owner or Admin sets a
// rule in Zharp. Zharp then signs the run with approval "rule", the rule, and no approver:
//
//	unattended:
//	  - action: restart-container
//	    targets: ["checkout-worker"]
//	    max_per_hour: 1        # and/or max_per_day
//
// The agent takes nothing on trust here. After the checks every request goes through, a rule run
// needs: a complete rule set by an Owner or Admin; an action of the restart class, which is fixed
// in this file (nothing in actions.yaml can add Reboot, Stop, Kill, Block IPs...); an entry that
// names the action and exactly this target; and room under that entry's limit by the agent's own
// count. The count is kept in the actions state file, so it survives a restart, and is written
// before the run starts: if it can't be saved, nothing runs.
//
// An entry with any mistake (a field it doesn't know, no limit, no target, a wildcard) is left out
// whole and reported to Zharp with why. It is never read as something wider.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"runtime"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// approvalRule is the approval level of a run a rule started. Agents before this feature don't
// know it and refuse the request (checkApproval: unknown approval level).
const approvalRule = "rule"

// Why a rule run was refused, for Zharp to act on (actionResult.Reason). A rule run refused by a
// check every request goes through (signature, freshness, replay, target, parameters) has none.
const (
	// reasonBadRule: the rule is missing, incomplete, not set by an Owner or Admin, or came with an approver.
	reasonBadRule = "bad_rule"
	// reasonLocked: the action always needs a person, whatever actions.yaml says.
	reasonLocked = "locked_action"
	// reasonNotUnattended: actions.yaml has no valid entry for this action on this target.
	reasonNotUnattended = "not_unattended"
	// reasonLimit: the entry's limit is used up, by this agent's count.
	reasonLimit = "limit_reached"
	// reasonNoCount: the agent can't read or save its count, so it can't tell.
	reasonNoCount = "count_unavailable"
)

const (
	maxUnattendedEntries = 50
	maxUnattendedTargets = 50
	maxCauseKey          = 300
)

// unattendedClass is the only kind of action that can run without a person: the ones that start
// or restart one thing and can be undone. Fixed here on purpose.
func unattendedClass(id string) bool {
	switch id {
	case "start-container", "start-service", "delete-pod":
		return true
	}
	return strings.HasPrefix(id, "restart-") && len(id) > len("restart-")
}

// unattendedLocked says why an action always needs a person, or "". A custom action also has to
// be one its own `approval` leaves open.
func unattendedLocked(def actionDef) string {
	if !unattendedClass(def.ID) {
		return def.ID + " always needs a person's approval"
	}
	if def.Approval != "none" {
		return fmt.Sprintf("%s needs a person: its approval on this server is %s", def.ID, def.Approval)
	}
	return ""
}

// signedRule is the rule a run was started by, as Zharp signed it.
type signedRule struct {
	ID    int64         `json:"id"`
	SetBy *signedPerson `json:"setBy"`
	SetAt string        `json:"setAt"`
	// CauseKey is the incident cause the rule answers; empty when it answers any cause.
	CauseKey string `json:"causeKey"`
}

func hasRule(raw json.RawMessage) bool {
	t := bytes.TrimSpace(raw)
	return len(t) > 0 && !bytes.Equal(t, []byte("null"))
}

// parseSignedRule reads a run's rule strictly and checks what goes with it.
func parseSignedRule(s signedRun, now time.Time) (*signedRule, error) {
	if !hasRule(s.Rule) {
		return nil, errors.New("the request names no rule")
	}
	var r signedRule
	dec := json.NewDecoder(bytes.NewReader(s.Rule))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return nil, errors.New("the rule isn't one this agent understands")
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("the rule isn't one this agent understands")
	}
	switch {
	case s.Approval != approvalRule:
		return &r, fmt.Errorf("a rule goes with approval %q, not %q", approvalRule, s.Approval)
	case s.ApprovedBy != nil:
		return &r, errors.New("a rule run has no approver, and this one names one")
	case s.RequestedBy == nil || s.RequestedBy.Role != "ai":
		return &r, errors.New("only Zharp itself starts a run by a rule")
	case r.ID <= 0:
		return &r, errors.New("the rule has no id")
	case r.SetBy == nil || r.SetBy.ID <= 0:
		return &r, errors.New("the rule doesn't say who set it")
	case !isAdminRole(r.SetBy):
		return &r, errors.New("the rule wasn't set by an Owner or Admin")
	case len(r.CauseKey) > maxCauseKey:
		return &r, errors.New("the rule's cause is too long")
	}
	at, err := time.Parse(time.RFC3339Nano, r.SetAt)
	if err != nil {
		return &r, errors.New("the rule doesn't say when it was set")
	}
	if at.Sub(now) > maxClockSkew {
		return &r, errors.New("the rule was set in the future")
	}
	return &r, nil
}

// ruleForLog is the rule a signed request names, whatever is wrong with it, for the server's log.
func ruleForLog(raw json.RawMessage) *signedRule {
	var r signedRule
	if !hasRule(raw) || json.Unmarshal(raw, &r) != nil {
		return nil
	}
	return &r
}

// unattendedEntry is one valid entry of actions.yaml's `unattended`, targets as the agent
// compares them: a container's name, a service's full name, <namespace>/<name>, or "server".
type unattendedEntry struct {
	Action  string   `json:"action"`
	Targets []string `json:"targets"`
	// At least one is set; when both are, both hold.
	MaxPerHour int `json:"maxPerHour,omitempty"`
	MaxPerDay  int `json:"maxPerDay,omitempty"`
}

// unattendedInvalid is an entry that was left out. Entry counts from 1; 0 is the list itself.
type unattendedInvalid struct {
	Entry  int    `json:"entry"`
	Action string `json:"action,omitempty"`
	Why    string `json:"why"`
}

func (i unattendedInvalid) String() string {
	switch {
	case i.Entry == 0:
		return "unattended: " + i.Why
	case i.Action != "":
		return fmt.Sprintf("unattended entry %d (%s): %s", i.Entry, i.Action, i.Why)
	}
	return fmt.Sprintf("unattended entry %d: %s", i.Entry, i.Why)
}

type unattendedList struct {
	entries []unattendedEntry
	invalid []unattendedInvalid
}

// unattendedBlock is what the agent advertises about it, in its actions block.
type unattendedBlock struct {
	// Supported is always true: agents that can't do this send no block.
	Supported bool `json:"supported"`
	// FileSha256 is the SHA-256 of actions.yaml's exact bytes, in hex; null when there is no file
	// or it couldn't be read.
	FileSha256 *string             `json:"fileSha256"`
	Entries    []unattendedEntry   `json:"entries"`
	Invalid    []unattendedInvalid `json:"invalid"`
}

func newUnattendedBlock(l unattendedList, sha string) unattendedBlock {
	b := unattendedBlock{Supported: true, Entries: append([]unattendedEntry{}, l.entries...), Invalid: append([]unattendedInvalid{}, l.invalid...)}
	if sha != "" {
		b.FileSha256 = &sha
	}
	return b
}

func fileSha256(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// unattendedFileTrusted: only the server's administrators could have written the file. Windows
// and macOS check that for the whole of actions.yaml (actionsFileTrusted). On Linux the root helper
// checks it before running a custom action, but nothing would for a container restart, so an
// `unattended` list counts only in a file root owns and nobody else can write. A variable for tests.
var unattendedFileTrusted = func(path string) error {
	if runtime.GOOS == "linux" {
		return checkRootOwned(path)
	}
	return checkActionsFileTrusted(path)
}

// distrust drops every entry and says why: the file isn't the administrators' alone.
func (l unattendedList) distrust(err error) unattendedList {
	return unattendedList{invalid: append([]unattendedInvalid{{Why: "none of it is used: " + err.Error()}}, l.invalid...)}
}

// parseUnattended reads the `unattended` list. custom are the file's own valid actions.
func parseUnattended(n *yaml.Node, custom []actionDef) unattendedList {
	var l unattendedList
	if n == nil || (n.Kind == yaml.ScalarNode && n.Tag == "!!null") {
		return l
	}
	if n.Kind != yaml.SequenceNode {
		l.invalid = append(l.invalid, unattendedInvalid{Why: "must be a list of entries, each with action, targets and max_per_hour or max_per_day"})
		return l
	}
	defs := map[string]actionDef{}
	for _, d := range custom {
		defs[d.ID] = d
	}
	for _, d := range builtinActions {
		defs[d.ID] = d
	}
	// Which entry first listed an action on a target: listing it again would give it two limits.
	taken := map[string]int{}
	for i, c := range n.Content {
		if i == maxUnattendedEntries {
			l.invalid = append(l.invalid, unattendedInvalid{Why: fmt.Sprintf("only the first %d entries are read", maxUnattendedEntries)})
			break
		}
		e, err := parseUnattendedEntry(c, defs)
		if err == nil {
			for _, t := range e.Targets {
				if first, dup := taken[e.Action+"\n"+t]; dup {
					err = fmt.Errorf("%s is already in entry %d", t, first)
					break
				}
			}
		}
		if err != nil {
			l.invalid = append(l.invalid, unattendedInvalid{Entry: i + 1, Action: e.Action, Why: err.Error()})
			continue
		}
		for _, t := range e.Targets {
			taken[e.Action+"\n"+t] = i + 1
		}
		l.entries = append(l.entries, e)
	}
	return l
}

func parseUnattendedEntry(n *yaml.Node, defs map[string]actionDef) (unattendedEntry, error) {
	var e unattendedEntry
	if n.Kind != yaml.MappingNode {
		return e, errors.New("must have action, targets and max_per_hour or max_per_day")
	}
	fields := map[string]*yaml.Node{}
	var unknown, twice string
	for i := 0; i+1 < len(n.Content); i += 2 {
		k := n.Content[i].Value
		switch k {
		case "action", "targets", "max_per_hour", "max_per_day":
			if fields[k] != nil {
				twice = k
			}
			fields[k] = n.Content[i+1]
		default:
			if unknown == "" {
				unknown = shorten(k)
				if unknown == "" {
					unknown = "(empty)"
				}
			}
		}
	}
	// The action first, so whatever else is wrong the report can name it.
	a := fields["action"]
	if a != nil && a.Kind == yaml.ScalarNode && customIDRe.MatchString(a.Value) {
		e.Action = a.Value
	}
	switch {
	case unknown != "":
		return e, fmt.Errorf("%q is not a field (action, targets, max_per_hour, max_per_day)", unknown)
	case twice != "":
		return e, fmt.Errorf("%s is given twice", twice)
	case a == nil:
		return e, errors.New("action is missing")
	case e.Action == "":
		return e, errors.New("action must be the id of one action")
	}
	if !unattendedClass(e.Action) {
		return e, errors.New(e.Action + " always needs a person's approval")
	}
	def, ok := defs[e.Action]
	if !ok {
		return e, fmt.Errorf("this server has no action %q", e.Action)
	}
	if why := unattendedLocked(def); why != "" {
		return e, errors.New(why)
	}
	if len(def.Params) > 0 {
		return e, errors.New(def.ID + " takes values, so a person has to see them first")
	}

	ts := fields["targets"]
	if ts == nil {
		return e, errors.New("targets is missing")
	}
	if ts.Kind != yaml.SequenceNode {
		return e, errors.New(`targets must be a list, like ["checkout-worker"]`)
	}
	if len(ts.Content) == 0 {
		return e, errors.New("targets is empty")
	}
	if len(ts.Content) > maxUnattendedTargets {
		return e, fmt.Errorf("targets has more than %d names", maxUnattendedTargets)
	}
	var targets []string
	seen := map[string]bool{}
	for _, c := range ts.Content {
		if c.Kind != yaml.ScalarNode || c.Tag != "!!str" {
			return e, errors.New("every target must be a name in quotes")
		}
		t, err := parseUnattendedTarget(def, c.Value)
		if err != nil {
			return e, err
		}
		if seen[t] {
			return e, fmt.Errorf("target %s is listed twice", t)
		}
		seen[t] = true
		targets = append(targets, t)
	}

	hour, day := fields["max_per_hour"], fields["max_per_day"]
	if hour == nil && day == nil {
		return e, errors.New("has no limit: add max_per_hour or max_per_day")
	}
	perHour, err := parseLimit("max_per_hour", hour)
	if err != nil {
		return e, err
	}
	perDay, err := parseLimit("max_per_day", day)
	if err != nil {
		return e, err
	}
	e.Targets, e.MaxPerHour, e.MaxPerDay = targets, perHour, perDay
	return e, nil
}

func parseLimit(name string, n *yaml.Node) (int, error) {
	if n == nil {
		return 0, nil
	}
	v, err := strconv.Atoi(n.Value)
	if n.Kind != yaml.ScalarNode || n.Tag != "!!int" || err != nil || v < 1 {
		return 0, fmt.Errorf("%s must be a whole number, 1 or more", name)
	}
	return v, nil
}

// parseUnattendedTarget checks one target's name and writes it the way runs are compared.
func parseUnattendedTarget(def actionDef, name string) (string, error) {
	if strings.ContainsAny(name, "*?[]{}") {
		return "", fmt.Errorf("target %q: wildcards aren't allowed, name each target", shorten(name))
	}
	bad := func(want string) error { return fmt.Errorf("target %q is not %s", shorten(name), want) }
	switch {
	case !def.Builtin && def.Target == targetServer:
		if name != targetServer {
			return "", bad(`"server", which is what ` + def.ID + " acts on")
		}
	case !def.Builtin:
		if want := strings.TrimPrefix(def.Target, "container:"); name != want {
			return "", bad(fmt.Sprintf("%q, the container %s acts on", want, def.ID))
		}
	case def.Target == targetContainer:
		if !containerNameRe.MatchString(name) {
			return "", bad("a container's name")
		}
	case def.Target == targetService:
		unit, err := normalizeUnit(name)
		if err != nil {
			return "", bad("a service's name")
		}
		if why := protectedService(unit, strings.TrimSuffix(def.ID, "-service")); why != "" {
			return "", errors.New(why)
		}
		return unit, nil
	case def.Target == targetDeployment || def.Target == targetPod:
		ns, obj, ok := strings.Cut(name, "/")
		if !ok || !k8sNamespaceRe.MatchString(ns) || !k8sNameRe.MatchString(obj) {
			return "", bad("<namespace>/<name>")
		}
	default:
		return "", errors.New(def.ID + " has no target that can be listed")
	}
	return name, nil
}

func shorten(s string) string {
	if len(s) > 80 {
		return strings.ToValidUTF8(s[:80], "") + "…"
	}
	return s
}

// unattendedTargetOf is what a checked run acts on, as entries write it.
func unattendedTargetOf(def actionDef, p actionParams) string {
	switch {
	case !def.Builtin:
		return strings.TrimPrefix(def.Target, "container:")
	case def.Target == targetDeployment || def.Target == targetPod:
		return p.Namespace + "/" + p.Name
	}
	return p.Name
}

// unattendedFor finds the entry for an action on exactly this target.
func (r *actionRegistry) unattendedFor(action, target string) (unattendedEntry, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, e := range r.unattended.entries {
		if e.Action == action && contains(e.Targets, target) {
			return e, true
		}
	}
	return unattendedEntry{}, false
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// checkRule is checkApproval's counterpart for a rule run, and the last check before it starts:
// when it passes, the run is already counted. It returns a reason code and why, or "".
func (a *actionRunner) checkRule(def actionDef, p actionParams, s signedRun, rule *signedRule, now time.Time) (string, string) {
	if why := unattendedLocked(def); why != "" {
		return reasonLocked, why
	}
	target := unattendedTargetOf(def, p)
	e, ok := a.reg.unattendedFor(def.ID, target)
	if !ok || len(def.Params) > 0 {
		return reasonNotUnattended, fmt.Sprintf("this server's actions.yaml doesn't let %s on %s run without asking", def.ID, target)
	}
	return a.state.countUnattended(e, unattendedRun{Action: def.ID, Target: target, RuleID: rule.ID, RunID: s.RunID}, now)
}

// unattendedRun is one run counted against an entry's limit, in the actions state file. Runs are
// kept by action and target rather than by entry, so editing the file doesn't clear the count.
type unattendedRun struct {
	Action string `json:"action"`
	Target string `json:"target"`
	At     int64  `json:"at"` // Unix milliseconds
	RuleID int64  `json:"ruleId"`
	RunID  int64  `json:"runId"`
}

// countUnattended counts a run against its entry, or says why it can't start. The count is on
// disk before this returns "".
func (st *actionsState) countUnattended(e unattendedEntry, run unattendedRun, now time.Time) (string, string) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.file == "" {
		return reasonNoCount, "this agent has no state file to count runs in"
	}
	// Never earlier than the last run counted: with the clock moved back, that run is still "just
	// now", and a new one can't be written down as older than it.
	at := now.UnixMilli()
	for _, r := range st.data.Unattended {
		if r.At > at {
			at = r.At
		}
	}
	for _, w := range []struct {
		max    int
		window time.Duration
		name   string
	}{{e.MaxPerHour, time.Hour, "an hour"}, {e.MaxPerDay, 24 * time.Hour, "a day"}} {
		if w.max <= 0 {
			continue
		}
		since := at - w.window.Milliseconds()
		if st.data.CountsLostAt > since {
			return reasonNoCount, "this agent's count of earlier runs was unreadable, so it can't tell if the limit is reached"
		}
		n := 0
		for _, r := range st.data.Unattended {
			if r.At > since && r.Action == e.Action && contains(e.Targets, r.Target) {
				n++
			}
		}
		if n >= w.max {
			return reasonLimit, fmt.Sprintf("%s already ran without asking %d of %d times in %s", e.Action, n, w.max, w.name)
		}
	}
	before := st.data.Unattended
	kept := make([]unattendedRun, 0, len(before)+1)
	for _, r := range before {
		if r.At > at-(24*time.Hour).Milliseconds() {
			kept = append(kept, r)
		}
	}
	run.At = at
	st.data.Unattended = append(kept, run)
	if err := st.write(true); err != nil {
		st.data.Unattended = before
		return reasonNoCount, "this agent couldn't save its count of runs (" + err.Error() + ")"
	}
	return "", ""
}
