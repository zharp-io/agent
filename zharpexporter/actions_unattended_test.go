package zharpexporter

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"go.uber.org/zap"
)

const unattendedYAML = `
actions:
  - id: restart-queue
    label: Restart the queue
    run: /opt/restart-queue
  - id: restart-core
    label: Restart the core
    run: /opt/restart-core
    approval: admins
  - id: restart-one
    label: Restart one
    run: ["/opt/restart-one", "{which}"]
    params: { which: { type: enum, values: ["1", "2"] } }
  - id: reload-web
    label: Reload the web server
    run: /opt/reload-web
unattended:
  - action: restart-container
    targets: ["checkout-worker", "mailer"]
    max_per_hour: 1
  - action: delete-pod
    targets: ["prod/web-1"]
    max_per_day: 2
  - action: restart-queue
    targets: ["server"]
    max_per_hour: 1
    max_per_day: 2
`

// unattendedRunner is testRunner with an actions.yaml its administrators are taken to own.
func unattendedRunner(t *testing.T, fe *fakeExec, yaml string) (*actionRunner, time.Time) {
	t.Helper()
	old := unattendedFileTrusted
	unattendedFileTrusted = func(string) error { return nil }
	t.Cleanup(func() { unattendedFileTrusted = old })
	oldT := actionsFileTrusted
	actionsFileTrusted = func(string) error { return nil }
	t.Cleanup(func() { actionsFileTrusted = oldT })
	a, now := testRunner(t, true, fe)
	writeActions(t, a, yaml)
	a.reg.reload(now)
	return a, now
}

func writeActions(t *testing.T, a *actionRunner, yaml string) {
	t.Helper()
	if err := os.WriteFile(a.reg.file, []byte(yaml), 0o644); err != nil {
		t.Fatal(err)
	}
}

const goodRule = `{"causeKey":"redis-connection-lost","id":42,"setAt":"2026-12-07T09:00:00.000Z","setBy":{"id":5,"name":"Dana","role":"owner"}}`

// byRule makes a signed request one a rule started.
func byRule(s *signedRun) {
	s.Approval = "rule"
	s.RequestedBy = &signedPerson{ID: 0, Name: "Zharp AI", Role: "ai"}
	s.ApprovedBy = nil
	s.Rule = json.RawMessage(goodRule)
}

func ruleRun(a *actionRunner, id int64, action, name string, mods ...func(*signedRun)) actionRun {
	params := map[string]any{}
	if name != "" {
		params["name"] = name
	}
	if action == "delete-pod" {
		params["namespace"], params["name"], _ = strings.Cut(name, "/")
	}
	r := actionRun{RunID: id, ActionID: action, Params: params, QueuedAt: a.now().UTC().Format(time.RFC3339)}
	return sr(a, r, append([]func(*signedRun){byRule}, mods...)...)
}

func restartedRunner(t *testing.T, a *actionRunner, fe *fakeExec) *actionRunner {
	b := newActionRunner(&Config{APIKey: "test-key", ActionsFile: a.reg.file, ActionsPublicKey: testPubB64(),
		ActionsStateFile: a.state.file, ActionsLogFile: a.log.file}, zap.NewNop(), "host-1")
	b.setIdentity(testServerID, testWorkspaceID)
	b.enabled, b.now = a.enabled, a.now
	useFakes(t, b, fe)
	return b
}

func wantRefused(t *testing.T, r actionResult, reason, text string) {
	t.Helper()
	if r.Status != "refused" || r.Reason != reason || !strings.Contains(r.Error, text) {
		t.Errorf("want refused/%s (%q), got %s/%s: %s", reason, text, r.Status, r.Reason, r.Error)
	}
}

func TestUnattendedRuns(t *testing.T) {
	fe := &fakeExec{}
	a, now := unattendedRunner(t, fe, unattendedYAML)
	r := a.execute(ruleRun(a, 1, "restart-container", "checkout-worker"))
	if r.Status != "succeeded" || r.Reason != "" || fe.count("restart") != 1 {
		t.Fatalf("listed: %+v", r)
	}
	// One an hour for the entry, whichever of its targets; a refused run isn't counted.
	wantRefused(t, a.execute(ruleRun(a, 2, "restart-container", "checkout-worker")), "limit_reached", "1 of 1 times in an hour")
	wantRefused(t, a.execute(ruleRun(a, 3, "restart-container", "mailer")), "limit_reached", "")
	// A person's approval doesn't need the entry and isn't held back by its limit.
	if r := a.execute(sr(a, actionRun{RunID: 4, ActionID: "restart-container", Params: map[string]any{"name": "checkout-worker"}, QueuedAt: now.Format(time.RFC3339)})); r.Status != "succeeded" {
		t.Fatalf("approved by a person: %+v", r)
	}
	a.now = func() time.Time { return now.Add(59 * time.Minute) }
	wantRefused(t, a.execute(ruleRun(a, 5, "restart-container", "mailer")), "limit_reached", "")
	a.now = func() time.Time { return now.Add(time.Hour) }
	if r := a.execute(ruleRun(a, 6, "restart-container", "mailer")); r.Status != "succeeded" {
		t.Fatalf("an hour later: %+v", r)
	}

	// Per day, and a custom restart with both limits.
	a.now = func() time.Time { return now }
	for i, want := range []string{"succeeded", "succeeded", "refused"} {
		if r := a.execute(ruleRun(a, int64(10+i), "delete-pod", "prod/web-1")); r.Status != want {
			t.Fatalf("pod %d: %+v", i, r)
		}
	}
	for i, c := range []struct {
		at   time.Duration
		want string
	}{{0, "succeeded"}, {30 * time.Minute, "refused"}, {time.Hour, "succeeded"}, {3 * time.Hour, "refused"}, {24 * time.Hour, "succeeded"}} {
		a.now = func() time.Time { return now.Add(2*time.Hour + c.at) }
		if r := a.execute(ruleRun(a, int64(20+i), "restart-queue", "")); r.Status != c.want {
			t.Fatalf("custom at %s: %+v", c.at, r)
		}
	}
}

func TestUnattendedRefusals(t *testing.T) {
	fe := &fakeExec{}
	a, now := unattendedRunner(t, fe, unattendedYAML)
	rule := func(s string) func(*signedRun) { return func(r *signedRun) { r.Rule = json.RawMessage(s) } }
	swap := func(old, new string) func(*signedRun) { return rule(strings.Replace(goodRule, old, new, 1)) }
	id := int64(100)
	for _, c := range []struct {
		name, action, target string
		mod                  func(*signedRun)
		reason, text         string
	}{
		{"no rule", "restart-container", "mailer", rule(""), "bad_rule", "names no rule"},
		{"null rule", "restart-container", "mailer", rule("null"), "bad_rule", "names no rule"},
		{"rule not an object", "restart-container", "mailer", rule(`"42"`), "bad_rule", "understands"},
		{"id as text", "restart-container", "mailer", swap(`42`, `"42"`), "bad_rule", "understands"},
		{"unknown field", "restart-container", "mailer", swap(`"id":42`, `"id":42,"any":true`), "bad_rule", "understands"},
		{"no id", "restart-container", "mailer", swap(`"id":42,`, ``), "bad_rule", "no id"},
		{"nobody set it", "restart-container", "mailer", swap(`{"id":5,"name":"Dana","role":"owner"}`, `null`), "bad_rule", "who set it"},
		{"set by a member", "restart-container", "mailer", swap(`owner`, `member`), "bad_rule", "Owner or Admin"},
		{"set by Zharp AI", "restart-container", "mailer", swap(`owner`, `ai`), "bad_rule", "Owner or Admin"},
		{"no setAt", "restart-container", "mailer", swap(`2026-12-07T09:00:00.000Z`, ``), "bad_rule", "when it was set"},
		{"set in the future", "restart-container", "mailer", swap(`2026-12-07`, `2026-12-09`), "bad_rule", "future"},
		{"long cause", "restart-container", "mailer", swap(`redis-connection-lost`, strings.Repeat("x", 301)), "bad_rule", "too long"},
		{"with an approver", "restart-container", "mailer", func(s *signedRun) { s.ApprovedBy = &signedPerson{ID: 5, Role: "owner"} }, "bad_rule", "approver"},
		{"asked by a person", "restart-container", "mailer", func(s *signedRun) { s.RequestedBy = &signedPerson{ID: 5, Role: "owner"} }, "bad_rule", "only Zharp"},
		{"asked by nobody", "restart-container", "mailer", func(s *signedRun) { s.RequestedBy = nil }, "bad_rule", "only Zharp"},
		{"rule with another approval", "restart-container", "mailer", func(s *signedRun) { s.Approval = "none" }, "bad_rule", `not "none"`},

		{"another container", "restart-container", "api", nil, "not_unattended", "actions.yaml doesn't let"},
		{"part of a name", "restart-container", "mail", nil, "not_unattended", ""},
		{"same target, other action", "start-container", "mailer", nil, "not_unattended", ""},
		{"same pod name, other namespace", "delete-pod", "dev/web-1", nil, "not_unattended", ""},
		{"custom, takes values", "restart-one", "", func(s *signedRun) { s.Params = map[string]any{"which": "1"} }, "not_unattended", ""},

		{"stop", "stop-container", "mailer", nil, "locked_action", "person"},
		{"kill", "kill-container", "mailer", nil, "locked_action", ""},
		{"scale", "scale-to-zero", "web", nil, "locked_action", ""},
		{"reboot", "reboot-server", "", nil, "locked_action", ""},
		{"isolate", "isolate-server", "", nil, "locked_action", ""},
		{"custom, not a restart", "reload-web", "", nil, "locked_action", ""},
		{"custom restart its file keeps for admins", "restart-core", "", nil, "locked_action", "admins"},

		// The checks every request goes through come first and have no reason code.
		{"stale", "restart-container", "mailer", func(s *signedRun) { s.IssuedAt = now.Add(-61 * time.Second).Format(time.RFC3339Nano) }, "", "older than 60 s"},
		{"other server", "restart-container", "mailer", func(s *signedRun) { s.ServerID = 8 }, "", "server #8"},
		{"target is another container", "restart-container", "mailer", func(s *signedRun) { s.Target.Name = "api" }, "", "Target not allowed"},
		{"extra parameter", "restart-container", "mailer", func(s *signedRun) { s.Params["cmd"] = "x" }, "", "Bad parameters"},
	} {
		id++
		var mods []func(*signedRun)
		if c.mod != nil {
			mods = append(mods, c.mod)
		}
		t.Run(c.name, func(t *testing.T) {
			wantRefused(t, a.execute(ruleRun(a, id, c.action, c.target, mods...)), c.reason, c.text)
		})
	}
	bad := ruleRun(a, 900, "restart-container", "mailer")
	bad.Signed = signWith(testPriv2, runContext, map[string]any{"v": 1})
	wantRefused(t, a.execute(bad), "", "doesn't trust")
	if len(fe.calls) != 0 || len(a.state.data.Unattended) != 0 {
		t.Fatalf("refused runs executed %q or counted %v", fe.calls, a.state.data.Unattended)
	}

	// A copy of a request that ran.
	ok := ruleRun(a, 901, "restart-container", "mailer")
	if r := a.execute(ok); r.Status != "succeeded" {
		t.Fatalf("ran: %+v", r)
	}
	wantRefused(t, a.execute(ok), "", "replay")
}

// Nothing in the file can unlock an action, and nothing is allowed without the list.
func TestUnattendedFileCantUnlock(t *testing.T) {
	want := map[string]bool{"restart-container": true, "restart-deployment": true, "restart-service": true, "start-container": true, "start-service": true, "delete-pod": true}
	for _, goos := range []string{"linux", "windows", "darwin"} {
		for _, d := range builtinsFor(goos) {
			if got := unattendedLocked(d) == ""; got != want[d.ID] {
				t.Errorf("%s on %s: can run unattended = %v", d.ID, goos, got)
			}
		}
	}

	fe := &fakeExec{}
	a, _ := unattendedRunner(t, fe, "unattended:\n  - action: reboot-server\n    targets: [\"server\"]\n    max_per_day: 1\n  - action: kill-container\n    targets: [\"api\"]\n    max_per_day: 1\n")
	wantRefused(t, a.execute(ruleRun(a, 1, "reboot-server", "")), "locked_action", "")
	wantRefused(t, a.execute(ruleRun(a, 2, "kill-container", "api")), "locked_action", "")
	if u := a.reg.block(true).Unattended; len(u.Entries) != 0 || len(u.Invalid) != 2 {
		t.Fatalf("advertised: %+v", u)
	}
	// Even an entry that got past the file's check.
	a.reg.unattended.entries = []unattendedEntry{{Action: "kill-container", Targets: []string{"api"}, MaxPerDay: 9}}
	if reason, _ := a.checkRule(builtin("kill-container"), actionParams{Name: "api"}, signedRun{}, &signedRule{ID: 1}, a.now()); reason != "locked_action" {
		t.Fatalf("kill: %q", reason)
	}

	for i, y := range []string{"", "[]", "enabled: false\nunattended:\n  - action: restart-container\n    targets: [\"api\"]\n    max_per_hour: 1\n"} {
		writeActions(t, a, y)
		wantRefused(t, a.execute(ruleRun(a, int64(10+i), "restart-container", "api")), "not_unattended", "")
	}
	_ = os.Remove(a.reg.file)
	wantRefused(t, a.execute(ruleRun(a, 20, "restart-container", "api")), "not_unattended", "")
	if len(fe.calls) != 0 {
		t.Fatalf("executed: %q", fe.calls)
	}
}

func TestParseUnattended(t *testing.T) {
	entry := func(s string) string { return "unattended:\n  - " + strings.ReplaceAll(s, "\n", "\n    ") + "\n" }
	for _, c := range []struct{ name, yaml, why string }{
		{"unknown field", entry("action: restart-container\ntargets: [\"a\"]\nmax_per_hour: 1\nhours: any"), `"hours" is not a field`},
		{"misspelt limit", entry("action: restart-container\ntargets: [\"a\"]\nmax_per_hr: 1"), `"max_per_hr" is not a field`},
		{"no limit", entry("action: restart-container\ntargets: [\"a\"]"), "has no limit"},
		{"zero", entry("action: restart-container\ntargets: [\"a\"]\nmax_per_hour: 0"), "1 or more"},
		{"negative", entry("action: restart-container\ntargets: [\"a\"]\nmax_per_day: -1"), "1 or more"},
		{"fraction", entry("action: restart-container\ntargets: [\"a\"]\nmax_per_hour: 1.5"), "1 or more"},
		{"text limit", entry("action: restart-container\ntargets: [\"a\"]\nmax_per_hour: \"1\""), "1 or more"},
		{"empty limit", entry("action: restart-container\ntargets: [\"a\"]\nmax_per_hour:"), "1 or more"},
		{"one good limit, one bad", entry("action: restart-container\ntargets: [\"a\"]\nmax_per_hour: 1\nmax_per_day: 0"), "max_per_day"},
		{"limit twice", entry("action: restart-container\ntargets: [\"a\"]\nmax_per_hour: 1\nmax_per_hour: 9"), ""},
		{"no targets", entry("action: restart-container\nmax_per_hour: 1"), "targets is missing"},
		{"empty targets", entry("action: restart-container\ntargets: []\nmax_per_hour: 1"), "targets is empty"},
		{"one name, no list", entry("action: restart-container\ntargets: a\nmax_per_hour: 1"), "must be a list"},
		{"blank name", entry("action: restart-container\ntargets: [\"\"]\nmax_per_hour: 1"), "not a container's name"},
		{"wildcard", entry("action: restart-container\ntargets: [\"checkout-*\"]\nmax_per_hour: 1"), "wildcards"},
		{"wildcard among names", entry("action: restart-container\ntargets: [\"a\", \"b?\"]\nmax_per_hour: 1"), "wildcards"},
		{"number", entry("action: restart-container\ntargets: [1]\nmax_per_hour: 1"), "in quotes"},
		{"twice", entry("action: restart-container\ntargets: [\"a\", \"a\"]\nmax_per_hour: 1"), "listed twice"},
		{"no action", entry("targets: [\"a\"]\nmax_per_hour: 1"), "action is missing"},
		{"every action", entry("action: \"*\"\ntargets: [\"a\"]\nmax_per_hour: 1"), "id of one action"},
		{"a prefix", entry("action: restart-\ntargets: [\"a\"]\nmax_per_hour: 1"), "always needs"},
		{"locked", entry("action: stop-container\ntargets: [\"a\"]\nmax_per_hour: 1"), "always needs a person"},
		{"not here", entry("action: restart-nothing\ntargets: [\"server\"]\nmax_per_hour: 1"), "has no action"},
		{"pod without namespace", entry("action: delete-pod\ntargets: [\"web-1\"]\nmax_per_hour: 1"), "<namespace>/<name>"},
		{"pod in every namespace", entry("action: delete-pod\ntargets: [\"*/web-1\"]\nmax_per_hour: 1"), "wildcards"},
		{"not an entry", "unattended:\n  - restart-container\n", "must have action"},
		{"not a list", "unattended:\n  action: restart-container\n", "must be a list"},
	} {
		_, errs, l := parseActionsFile([]byte(c.yaml))
		if c.name == "limit twice" {
			// YAML's own rule or ours: either way nothing is allowed and it is reported.
			if len(l.entries) != 0 || len(errs)+len(l.invalid) == 0 {
				t.Errorf("%s: %+v %v", c.name, l, errs)
			}
			continue
		}
		if len(l.entries) != 0 || len(l.invalid) != 1 || !strings.Contains(l.invalid[0].Why, c.why) {
			t.Errorf("%s: %+v (%v)", c.name, l, errs)
		}
	}

	// A bad entry leaves the good ones, and the file's actions, as they are.
	defs, errs, l := parseActionsFile([]byte(unattendedYAML + `  - action: restart-core
    targets: ["server"]
    max_per_hour: 1
  - action: restart-one
    targets: ["server"]
    max_per_hour: 1
  - action: restart-container
    targets: ["mailer"]
    max_per_hour: 100
  - action: restart-queue
    targets: ["queue"]
    max_per_hour: 1
`))
	if len(defs) != 4 || len(errs) != 0 || !reflect.DeepEqual(l.entries, []unattendedEntry{
		{Action: "restart-container", Targets: []string{"checkout-worker", "mailer"}, MaxPerHour: 1},
		{Action: "delete-pod", Targets: []string{"prod/web-1"}, MaxPerDay: 2},
		{Action: "restart-queue", Targets: []string{"server"}, MaxPerHour: 1, MaxPerDay: 2},
	}) {
		t.Fatalf("good: %+v %v %+v", defs, errs, l.entries)
	}
	for i, why := range []string{"approval on this server is admins", "takes values", "already in entry 1", `not "server"`} {
		if i >= len(l.invalid) || l.invalid[i].Entry != i+4 || !strings.Contains(l.invalid[i].Why, why) {
			t.Fatalf("invalid %d: %+v", i, l.invalid)
		}
	}
	// A file that is wrong as a whole allows nothing.
	if _, errs, l := parseActionsFile([]byte("other: 1\n" + unattendedYAML)); len(errs) != 1 || len(l.entries) != 0 {
		t.Fatalf("whole file: %v %+v", errs, l)
	}
}

// Services are written with or without .service, and compared by their full name.
func TestUnattendedServices(t *testing.T) {
	defer func(w, m bool, b []actionDef) { onWindows, onMac, builtinActions = w, m, b }(onWindows, onMac, builtinActions)
	onWindows, onMac, builtinActions = false, false, builtinsFor("linux")
	parse := func(name string) unattendedList {
		_, _, l := parseActionsFile([]byte("unattended:\n  - action: restart-service\n    targets: [\"" + name + "\"]\n    max_per_day: 1\n"))
		return l
	}
	if l := parse("nginx"); len(l.entries) != 1 || l.entries[0].Targets[0] != "nginx.service" {
		t.Fatalf("nginx: %+v", l)
	}
	for _, n := range []string{"zharp-collector", "dbus.service", "a b", "worker@*"} {
		if l := parse(n); len(l.entries) != 0 || len(l.invalid) != 1 {
			t.Errorf("%s: %+v", n, l)
		}
	}
}

func TestUnattendedCountSurvives(t *testing.T) {
	fe := &fakeExec{}
	a, now := unattendedRunner(t, fe, unattendedYAML)
	if r := a.execute(ruleRun(a, 1, "restart-container", "mailer")); r.Status != "succeeded" {
		t.Fatalf("first: %+v", r)
	}
	// A restart of the agent.
	b := restartedRunner(t, a, fe)
	wantRefused(t, b.execute(ruleRun(b, 2, "restart-container", "mailer")), "limit_reached", "")
	// Edits to the file: the count is by action and target, not by entry.
	writeActions(t, b, "# edited\n"+strings.Replace(unattendedYAML, `"checkout-worker", "mailer"`, `"mailer"`, 1))
	wantRefused(t, b.execute(ruleRun(b, 3, "restart-container", "mailer")), "limit_reached", "")
	// The clock moved back, far and a little.
	for i, d := range []time.Duration{-time.Minute, -2 * time.Hour, -48 * time.Hour} {
		b.now = func() time.Time { return now.Add(d) }
		early := strings.Replace(goodRule, "2026-12-07", "2026-11-07", 1)
		wantRefused(t, b.execute(ruleRun(b, int64(10+i), "restart-container", "mailer", func(s *signedRun) { s.Rule = json.RawMessage(early) })), "limit_reached", "")
	}

	// A run counted while the clock was back isn't older than the one before it once the clock is right again.
	e := unattendedEntry{Action: "restart-container", Targets: []string{"x"}, MaxPerHour: 2}
	st := newActionsState(filepath.Join(t.TempDir(), "s.json"), zap.NewNop())
	run := unattendedRun{Action: "restart-container", Target: "x"}
	for i, c := range []struct {
		at   time.Duration
		want string
	}{{0, ""}, {-3 * time.Hour, ""}, {5 * time.Minute, "limit_reached"}, {61 * time.Minute, ""}} {
		if got, why := st.countUnattended(e, run, now.Add(c.at)); got != c.want {
			t.Fatalf("step %d: %q %s", i, got, why)
		}
	}
}

func TestUnattendedCountWrittenFirst(t *testing.T) {
	fe := &fakeExec{}
	a, now := unattendedRunner(t, fe, "unattended:\n  - action: restart-service\n    targets: [\"x\"]\n    max_per_hour: 1\n  - action: restart-container\n    targets: [\"api\"]\n    max_per_hour: 1\n")
	// On disk already while the action runs.
	saved := false
	a.metrics = func(context.Context, string, string) (metricReading, bool) {
		raw, _ := os.ReadFile(a.state.file)
		var d stateData
		saved = json.Unmarshal(raw, &d) == nil && len(d.Unattended) == 1 && d.Unattended[0].RuleID == 42 && d.Unattended[0].RunID == 1
		return metricReading{}, false
	}
	if r := a.execute(ruleRun(a, 1, "restart-container", "api")); r.Status != "succeeded" || !saved {
		t.Fatalf("not saved before the run: %+v", r)
	}

	// It can't be saved: nothing runs, and nothing is counted.
	e := unattendedEntry{Action: "restart-container", Targets: []string{"api"}, MaxPerHour: 1}
	file := filepath.Join(t.TempDir(), "in-the-way")
	_ = os.WriteFile(file, nil, 0o600)
	st := newActionsState(filepath.Join(file, "state.json"), zap.NewNop())
	st.data.CountsLostAt = 0
	if reason, _ := st.countUnattended(e, unattendedRun{Action: e.Action, Target: "api"}, now); reason != "count_unavailable" || len(st.data.Unattended) != 0 {
		t.Fatalf("unsaved: %q %v", reason, st.data.Unattended)
	}
	if reason, _ := newActionsState("", zap.NewNop()).countUnattended(e, unattendedRun{}, now); reason != "count_unavailable" {
		t.Fatalf("no state file: %q", reason)
	}

	// A state file that can't be read: earlier runs are unknown, also after another restart, until the window has passed.
	fe2 := &fakeExec{}
	_ = os.WriteFile(a.state.file, []byte("{broken"), 0o600)
	real := time.Now()
	a.now = func() time.Time { return real }
	b := restartedRunner(t, restartedRunner(t, a, fe2), fe2)
	wantRefused(t, b.execute(ruleRun(b, 5, "restart-container", "api")), "count_unavailable", "unreadable")
	if len(fe2.calls) != 0 {
		t.Fatalf("executed: %q", fe2.calls)
	}
	b.now = func() time.Time { return real.Add(61 * time.Minute) }
	if r := b.execute(ruleRun(b, 6, "restart-container", "api")); r.Status != "succeeded" {
		t.Fatalf("an hour later: %+v", r)
	}
}

func TestUnattendedConcurrent(t *testing.T) {
	fe := &fakeExec{}
	a, _ := unattendedRunner(t, fe, unattendedYAML)
	runs := make([]actionRun, 8)
	for i := range runs {
		runs[i] = ruleRun(a, int64(i+1), "restart-container", "mailer")
	}
	var wg sync.WaitGroup
	for _, r := range runs {
		wg.Add(1)
		go func(r actionRun) { defer wg.Done(); a.execute(r) }(r)
	}
	wg.Wait()
	if n := fe.count("restart"); n != 1 {
		t.Fatalf("ran %d times", n)
	}
}

// Taking an entry out counts at once, not at the next minute's read.
func TestUnattendedFileReadAgain(t *testing.T) {
	fe := &fakeExec{}
	a, _ := unattendedRunner(t, fe, unattendedYAML)
	writeActions(t, a, "# nothing\n")
	wantRefused(t, a.execute(ruleRun(a, 1, "restart-container", "mailer")), "not_unattended", "")

	// A file someone else could have written: none of the list counts.
	if runtime.GOOS == "linux" {
		_ = os.Chmod(a.reg.file, 0o666)
		if checkRootOwned(a.reg.file) == nil {
			t.Fatal("a file anyone can write passed")
		}
	}
	writeActions(t, a, unattendedYAML)
	unattendedFileTrusted = func(string) error { return errors.New("must be owned by root") }
	wantRefused(t, a.execute(ruleRun(a, 2, "restart-container", "mailer")), "not_unattended", "")
	b := a.reg.block(true)
	if len(b.Unattended.Entries) != 0 || len(b.Unattended.Invalid) != 1 || !strings.Contains(b.Unattended.Invalid[0].Why, "owned by root") || len(b.List) != len(builtinActions)+4 {
		t.Fatalf("untrusted: %+v", b.Unattended)
	}
}

func TestUnattendedAdvertised(t *testing.T) {
	a, _ := unattendedRunner(t, &fakeExec{}, "unattended:\n  - action: restart-container\n    targets: [\"checkout-worker\"]\n    max_per_hour: 1\n  - action: reboot-server\n    targets: [\"server\"]\n    max_per_day: 1\n")
	get := func(b actionsBlock) string {
		raw, _ := json.Marshal(b)
		var m map[string]json.RawMessage
		_ = json.Unmarshal(raw, &m)
		return string(m["unattended"])
	}
	const want = `{"supported":true,"fileSha256":"e1d0fd3a10ffe9e8f1bc5ec1f0bbff1e",` +
		`"entries":[{"action":"restart-container","targets":["checkout-worker"],"maxPerHour":1}],` +
		`"invalid":[{"entry":2,"action":"reboot-server","why":"reboot-server always needs a person's approval"}]}`
	data, _ := os.ReadFile(a.reg.file)
	exp := strings.Replace(want, "e1d0fd3a10ffe9e8f1bc5ec1f0bbff1e", fileSha256(data), 1)
	if got := get(a.reg.block(true)); got != exp || len(fileSha256(data)) != 64 {
		t.Fatalf("got  %s\nwant %s", got, exp)
	}
	if b := a.reg.block(true); b.Error == nil || !strings.Contains(*b.Error, "unattended entry 2 (reboot-server)") {
		t.Fatalf("error: %v", b.Error)
	}
	const none = `{"supported":true,"fileSha256":null,"entries":[],"invalid":[]}`
	if got := get(a.reg.block(false)); got != none {
		t.Fatalf("actions off: %s", got)
	}
	before := *a.reg.block(true).Unattended.FileSha256
	writeActions(t, a, string(data)+"# a note\n")
	a.reg.reread(a.now())
	if after := *a.reg.block(true).Unattended.FileSha256; after == before {
		t.Fatal("same fingerprint after an edit")
	}
	_ = os.Remove(a.reg.file)
	a.reg.reread(a.now())
	if got := get(a.reg.block(true)); got != none {
		t.Fatalf("no file: %s", got)
	}
}

func TestUnattendedLogged(t *testing.T) {
	a, now := unattendedRunner(t, &fakeExec{}, unattendedYAML)
	a.execute(ruleRun(a, 1, "restart-container", "mailer"))
	a.execute(ruleRun(a, 2, "restart-container", "mailer"))
	a.execute(ruleRun(a, 3, "restart-container", "mailer", func(s *signedRun) { s.IssuedAt = now.Add(-time.Hour).Format(time.RFC3339Nano) }))
	a.execute(sr(a, actionRun{RunID: 4, ActionID: "start-container", Params: map[string]any{"name": "api"}, QueuedAt: now.Format(time.RFC3339)}))
	f, err := os.Open(a.log.file)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var got []string
	for sc := bufio.NewScanner(f); sc.Scan(); {
		var e actionsLogEntry
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			t.Fatal(err)
		}
		got = append(got, e.Event+" "+e.Reason)
		if e.RunID == 4 {
			if e.Rule != nil || strings.Contains(sc.Text(), `"rule"`) {
				t.Fatalf("a person's run names a rule: %s", sc.Text())
			}
			continue
		}
		if e.Rule == nil || e.Rule.ID != 42 || e.Rule.SetBy == nil || e.Rule.SetBy.Name != "Dana" || e.Rule.SetAt == "" || e.Approval != "rule" {
			t.Fatalf("no rule on the line: %s", sc.Text())
		}
	}
	if want := []string{"accepted ", "result ", "refused limit_reached", "refused ", "result "}; !reflect.DeepEqual(got, want) {
		t.Fatalf("events: %q", got)
	}
}

// Agents before this feature know three approval levels. checkApproval is their check, unchanged:
// "rule" isn't one of them; and if a rule run were sent as one of the three, a run Zharp AI
// asked for still needs an Owner or Admin's approval.
func TestOlderAgentRefusesRule(t *testing.T) {
	s := signedRun{Action: "restart-container"}
	byRule(&s)
	if err := checkApproval(builtin("restart-container"), s); err == nil || !strings.Contains(err.Error(), `unknown approval level "rule"`) {
		t.Fatalf("rule: %v", err)
	}
	for _, level := range []string{"none", "admins", "second-person"} {
		s.Approval = level
		if err := checkApproval(builtin("restart-container"), s); err == nil || !strings.Contains(err.Error(), "only an Owner or Admin's approval") {
			t.Fatalf("%s: %v", level, err)
		}
	}
}

// The examples, with their comment marks taken off, are files the agent accepts.
func TestActionsExamplesWork(t *testing.T) {
	defer func(w, m bool, b []actionDef) { onWindows, onMac, builtinActions = w, m, b }(onWindows, onMac, builtinActions)
	for goos, text := range map[string]string{"linux": ActionsYAMLExample, "windows": ActionsYAMLExampleWindows, "darwin": ActionsYAMLExampleMac} {
		onWindows, onMac, builtinActions = goos == "windows", goos == "darwin", builtinsFor(goos)
		var out []string
		on := false
		for _, l := range strings.Split(text, "\n") {
			if l == "# actions:" || l == "# unattended:" {
				on = true
			} else if l == "#" {
				on = false
			}
			if on {
				l = strings.TrimPrefix(l, "# ")
			}
			out = append(out, l)
		}
		defs, errs, l := parseActionsFile([]byte(strings.Join(out, "\n")))
		if len(defs) != 1 || len(errs) != 0 || len(l.entries) != 1 || len(l.invalid) != 0 {
			t.Errorf("%s: %+v %v %+v", goos, defs, errs, l)
		}
	}
}

// The backend's own signature over a rule run (actions-signing.ts, canonical JSON, seed of 1s) runs
// here byte for byte: the two sides agree on the rule's fields.
func TestUnattendedCrossLanguage(t *testing.T) {
	fe := &fakeExec{}
	a, _ := unattendedRunner(t, fe, unattendedYAML)
	r := a.execute(actionRun{RunID: 812, Signed: &signedEnvelope{
		Payload: "eyJhY3Rpb24iOiJyZXN0YXJ0LWNvbnRhaW5lciIsImFwcHJvdmFsIjoicnVsZSIsImFwcHJvdmVkQnkiOm51bGwsImhvc3RuYW1lIjoiaG9zdC0xIiwiaXNzdWVkQXQiOiIyMDI2LTEyLTA4VDEwOjAwOjAwLjAwMFoiLCJwYXJhbXMiOnsibmFtZSI6ImNoZWNrb3V0LXdvcmtlciJ9LCJxdWV1ZWRBdCI6IjIwMjYtMTItMDhUMDk6NTk6NTguMDAwWiIsInJlcXVlc3RJZCI6IjgxMi4wMDExMjIzM2FhYmJjY2RkIiwicmVxdWVzdGVkQnkiOnsiaWQiOjAsIm5hbWUiOiJaaGFycCBBSSIsInJvbGUiOiJhaSJ9LCJydWxlIjp7ImNhdXNlS2V5IjpudWxsLCJpZCI6NDIsInNldEF0IjoiMjAyNi0xMi0wN1QwOTowMDowMC4wMDBaIiwic2V0QnkiOnsiaWQiOjUsIm5hbWUiOiJEYW5hIiwicm9sZSI6Im93bmVyIn19LCJydW5JZCI6ODEyLCJzZXJ2ZXJJZCI6NywidGFyZ2V0Ijp7ImtpbmQiOiJjb250YWluZXIiLCJuYW1lIjoiY2hlY2tvdXQtd29ya2VyIn0sInR5cGUiOiJhY3Rpb24tcnVuIiwidiI6MSwid29ya3NwYWNlSWQiOjF9",
		Sig:     "Y+to/vo2Z5ft+0sSDBcB8gppEFBS+azDAWJz3YcawmdhwfcA2XvuGyvdg7xc3qzUOUbxCdXcwajhoWKuj4dSAw==",
		KeyID:   "34750f98bd59fcfc",
	}})
	if r.Status != "succeeded" || fe.count("restart") != 1 {
		t.Fatalf("%+v", r)
	}
}
