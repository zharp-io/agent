package zharpexporter

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"
)

// Throwaway keys for the tests only: seeds of all 1s and all 2s (the backend's specs use the same).
var (
	testPriv  = ed25519.NewKeyFromSeed(repeatByte(1, 32))
	testPriv2 = ed25519.NewKeyFromSeed(repeatByte(2, 32))
)

const (
	testServerID    = 7
	testWorkspaceID = 1
)

func repeatByte(b byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = b
	}
	return out
}

func pubB64(k ed25519.PrivateKey) string {
	return base64.StdEncoding.EncodeToString(k.Public().(ed25519.PublicKey))
}

func testPubB64() string { return pubB64(testPriv) }

func signWith(k ed25519.PrivateKey, context string, payload any) *signedEnvelope {
	raw, err := json.Marshal(payload)
	if err != nil {
		panic(err)
	}
	return &signedEnvelope{
		Payload: base64.StdEncoding.EncodeToString(raw),
		Sig:     base64.StdEncoding.EncodeToString(ed25519.Sign(k, append([]byte(context), raw...))),
		KeyID:   keyIDOf(k.Public().(ed25519.PublicKey)),
	}
}

var nonce int

// sr signs a run the way Zharp does, for the runner's host, server and workspace, issued now.
func sr(a *actionRunner, r actionRun, mods ...func(*signedRun)) actionRun {
	return srWith(testPriv, a, r, mods...)
}

func srWith(k ed25519.PrivateKey, a *actionRunner, r actionRun, mods ...func(*signedRun)) actionRun {
	nonce++
	s := signedRun{
		V: 1, Type: "action-run", RequestID: fmt.Sprintf("%d.%016x", r.RunID, nonce), RunID: r.RunID,
		Action: r.ActionID, Params: r.Params, ServerID: testServerID, WorkspaceID: testWorkspaceID, Hostname: "host-1",
		IssuedAt: a.now().UTC().Format(time.RFC3339Nano), QueuedAt: r.QueuedAt,
		RequestedBy: &signedPerson{ID: 1, Name: "Ann", Role: "admin"}, Approval: "none",
	}
	if s.Params == nil {
		s.Params = map[string]any{}
	}
	name, _ := r.Params["name"].(string)
	s.Target = signedTarget{Kind: targetServer, Name: "host-1"}
	if def, ok := a.reg.lookup(r.ActionID); ok {
		s.Approval = approvalFloor(def)
		switch {
		case def.Target == targetContainer:
			s.Target = signedTarget{Kind: targetContainer, Name: name}
		case def.Target == targetService:
			s.Target = signedTarget{Kind: targetService, Name: name}
		case def.Target == targetDeployment || def.Target == targetPod:
			ns, _ := r.Params["namespace"].(string)
			s.Target = signedTarget{Kind: def.Target, Name: name, Namespace: ns}
		case strings.HasPrefix(def.Target, "container:"):
			s.Target = signedTarget{Kind: targetContainer, Name: strings.TrimPrefix(def.Target, "container:")}
		}
	}
	for _, m := range mods {
		m(&s)
	}
	r.Signed = signWith(k, runContext, s)
	return r
}

// The backend's own signature (src/apis/actions/actions-signing.ts, canonical JSON, seed of 1s)
// verifies here, byte for byte: the two sides agree on the format.
func TestCrossLanguageVector(t *testing.T) {
	const pubA = "iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w="
	if testPubB64() != pubA || keyIDOf(testPriv.Public().(ed25519.PublicKey)) != "34750f98bd59fcfc" {
		t.Fatalf("key derivation differs from the backend's")
	}
	keys, err := parsePublicKeys(pubA)
	if err != nil {
		t.Fatal(err)
	}
	env := &signedEnvelope{
		Payload: "eyJhY3Rpb24iOiJyZXN0YXJ0LWNvbnRhaW5lciIsImFwcHJvdmFsIjoibm9uZSIsImFwcHJvdmVkQnkiOm51bGwsImhvc3RuYW1lIjoid2ViLTEiLCJpc3N1ZWRBdCI6IjIwMjYtMTItMDhUMTA6MDA6MDAuMDAwWiIsInBhcmFtcyI6eyJncmFjZSI6MzAsIm5hbWUiOiJhcGkifSwicXVldWVkQXQiOiIyMDI2LTEyLTA4VDA5OjU5OjU4LjAwMFoiLCJyZXF1ZXN0SWQiOiI4MTIuMDAxMTIyMzNhYWJiY2NkZCIsInJlcXVlc3RlZEJ5Ijp7ImlkIjoxLCJuYW1lIjoiVGhvbWFzIDzDqT4iLCJyb2xlIjoiYWRtaW4ifSwicnVuSWQiOjgxMiwic2VydmVySWQiOjcsInRhcmdldCI6eyJraW5kIjoiY29udGFpbmVyIiwibmFtZSI6ImFwaSJ9LCJ0eXBlIjoiYWN0aW9uLXJ1biIsInYiOjEsIndvcmtzcGFjZUlkIjoxfQ==",
		Sig:     "7RUvuZvdMWPVmStIgWaOjYGATKHvcDQQsyQadvEo0CgQCnSHgMs7PWROODEvlMZtMsaUlXV8dc4rU6Kn2F4bDw==",
		KeyID:   "34750f98bd59fcfc",
	}
	payload, err := verifyEnvelope(keys, runContext, env)
	if err != nil {
		t.Fatal(err)
	}
	s, err := parseSignedRun(payload)
	if err != nil {
		t.Fatal(err)
	}
	if s.RunID != 812 || s.Action != "restart-container" || s.Target.Name != "api" || s.ServerID != 7 || s.Hostname != "web-1" || s.RequestedBy.Name != "Thomas <é>" || s.ApprovedBy != nil {
		t.Fatalf("payload: %+v", s)
	}
	if _, err := verifyEnvelope(keys, rotationContext, env); err == nil {
		t.Fatal("a run's signature must not pass as a rotation's")
	}
}

func TestSignatureFreshnessReplayIdentity(t *testing.T) {
	fe := &fakeExec{}
	a, now := testRunner(t, true, fe)
	queued := now.Format(time.RFC3339)
	base := actionRun{ActionID: "start-container", Params: map[string]any{"name": "api"}, QueuedAt: queued}
	run := func(id int64) actionRun { r := base; r.RunID = id; return r }

	cases := []struct {
		name string
		run  actionRun
		want string
	}{
		{"unsigned", run(1), "isn't signed"},
		{"other key", srWith(testPriv2, a, run(2)), "doesn't trust"},
		{"tampered", func() actionRun {
			r := sr(a, run(3))
			raw, _ := base64.StdEncoding.DecodeString(r.Signed.Payload)
			raw = []byte(strings.Replace(string(raw), "start-container", "kill-container", 1))
			r.Signed.Payload = base64.StdEncoding.EncodeToString(raw)
			return r
		}(), "doesn't match"},
		{"other run id", func() actionRun { r := sr(a, run(4)); r.RunID = 40; return r }(), "another run"},
		{"stale", sr(a, run(5), func(s *signedRun) { s.IssuedAt = now.Add(-61 * time.Second).Format(time.RFC3339Nano) }), "older than 60 s"},
		{"future", sr(a, run(6), func(s *signedRun) { s.IssuedAt = now.Add(31 * time.Second).Format(time.RFC3339Nano) }), "in the future"},
		{"other server", sr(a, run(7), func(s *signedRun) { s.ServerID = 8 }), "server #8"},
		{"other workspace", sr(a, run(8), func(s *signedRun) { s.WorkspaceID = 2 }), "workspace 2"},
		{"other host", sr(a, run(9), func(s *signedRun) { s.Hostname = "host-2" }), `host "host-2"`},
		{"not a run", sr(a, run(10), func(s *signedRun) { s.Type = "key-rotation" }), "not an action request"},
	}
	for _, c := range cases {
		r := a.execute(c.run)
		if r.Status != "refused" || !strings.Contains(r.Error, c.want) {
			t.Errorf("%s: %+v", c.name, r)
		}
	}
	if len(fe.calls) != 0 {
		t.Fatalf("refused runs executed something: %q", fe.calls)
	}

	// Within the skew: runs.
	ok := sr(a, run(20), func(s *signedRun) { s.IssuedAt = now.Add(25 * time.Second).Format(time.RFC3339Nano) })
	if r := a.execute(ok); r.Status != "succeeded" {
		t.Fatalf("25 s skew: %+v", r)
	}
	// The same signed request again: a replay, refused, even by a restarted agent.
	if r := a.execute(ok); r.Status != "refused" || !strings.Contains(r.Error, "replay") {
		t.Fatalf("replay: %+v", r)
	}
	restarted := newActionRunner(&Config{APIKey: "test-key", ActionsFile: a.reg.file, ActionsPublicKey: testPubB64(), ActionsStateFile: a.state.file}, zap.NewNop(), "host-1")
	restarted.setIdentity(testServerID, testWorkspaceID)
	restarted.enabled, restarted.now = a.enabled, a.now
	useFakes(t, restarted, fe)
	if r := restarted.execute(ok); r.Status != "refused" || !strings.Contains(r.Error, "replay") {
		t.Fatalf("replay after a restart: %+v", r)
	}

	// No identity yet; and a poll naming another workspace for the same API key isn't believed.
	fresh := newActionRunner(&Config{APIKey: "test-key", ActionsFile: a.reg.file, ActionsPublicKey: testPubB64(), ActionsStateFile: a.state.file}, zap.NewNop(), "host-1")
	fresh.enabled, fresh.now = a.enabled, a.now
	useFakes(t, fresh, fe)
	if r := fresh.execute(sr(fresh, run(21))); r.Status != "refused" || !strings.Contains(r.Error, "which server") {
		t.Fatalf("no identity: %+v", r)
	}
	fresh.setIdentity(testServerID, 99)
	if r := fresh.execute(sr(fresh, run(22), func(s *signedRun) { s.WorkspaceID = 99 })); r.Status != "refused" || !strings.Contains(r.Error, "first used in workspace 1") {
		t.Fatalf("workspace pin: %+v", r)
	}

	// No key at all, or a bad one: nothing runs.
	for _, key := range []string{"", "bm90IGEga2V5"} {
		old := ZharpActionsPublicKeys
		ZharpActionsPublicKeys = ""
		nk := newActionRunner(&Config{APIKey: "k", ActionsFile: a.reg.file, ActionsPublicKey: key, ActionsStateFile: filepath.Join(t.TempDir(), "s.json")}, zap.NewNop(), "host-1")
		ZharpActionsPublicKeys = old
		nk.setIdentity(testServerID, testWorkspaceID)
		nk.enabled, nk.now = a.enabled, a.now
	useFakes(t, nk, fe)
		if r := nk.execute(sr(nk, run(30))); r.Status != "refused" || !strings.Contains(r.Error, "key") {
			t.Fatalf("key %q: %+v", key, r)
		}
	}
	if fe.count("start") != 1 {
		t.Fatalf("ran %d times", fe.count("start"))
	}
}

func TestTargetsParamsApproval(t *testing.T) {
	fe := &fakeExec{inspect: `[]`}
	a, now := testRunner(t, true, fe)
	dir := filepath.Dir(a.reg.file)
	_ = os.WriteFile(a.reg.file, []byte("- id: flush-cache\n  label: Flush cache\n  run: redis-cli FLUSHDB\n  approval: second-person\n  target: container:redis\n"), 0o644)
	a.reg.reload(now)
	q := now.Format(time.RFC3339)
	id := int64(100)
	next := func(action string, params map[string]any) actionRun {
		id++
		return actionRun{RunID: id, ActionID: action, Params: params, QueuedAt: q}
	}
	ann := &signedPerson{ID: 1, Name: "Ann", Role: "admin"}
	bob := &signedPerson{ID: 2, Name: "Bob", Role: "owner"}
	mem := &signedPerson{ID: 3, Name: "Mo", Role: "member"}

	refused := []struct {
		name string
		run  actionRun
		want string
	}{
		{"target is another container", sr(a, next("start-container", map[string]any{"name": "api"}), func(s *signedRun) { s.Target.Name = "db" }), "Target not allowed"},
		{"server action on a container", sr(a, next("release-isolation", nil), func(s *signedRun) { s.Target = signedTarget{Kind: "container", Name: "x"} }), "acts on the server"},
		{"custom bound to its container", sr(a, next("flush-cache", nil), func(s *signedRun) { s.Target.Name = "api"; s.ApprovedBy = bob }), "container \"redis\" only"},
		{"unknown param", sr(a, next("start-container", map[string]any{"name": "api", "cmd": "rm -rf /"})), "doesn't take cmd"},
		{"param on a custom action", sr(a, next("flush-cache", map[string]any{"name": "redis", "db": "1"}), func(s *signedRun) { s.ApprovedBy = bob }), "doesn't take db"},
		{"bad enum-like value", sr(a, next("restart-container", map[string]any{"name": "api", "grace": "forever"})), "Bad parameters"},
		{"custom second-person, signed none", sr(a, next("flush-cache", map[string]any{"name": "redis"}), func(s *signedRun) { s.Approval = "none" }), "needs second-person approval"},
		{"second-person without approver", sr(a, next("isolate-server", nil), func(s *signedRun) { s.Approval = "second-person" }), "has none"},
		{"approved by the asker", sr(a, next("isolate-server", nil), func(s *signedRun) { s.Approval = "second-person"; s.ApprovedBy = ann }), "their own request"},
		{"approved by a member", sr(a, next("isolate-server", nil), func(s *signedRun) { s.Approval = "second-person"; s.ApprovedBy = mem }), "Owner or Admin"},
		{"built-in below its floor", sr(a, next("kill-container", map[string]any{"name": "api"}), func(s *signedRun) { s.Approval = "none" }), "needs admins approval"},
		{"admins asked by a member", sr(a, next("kill-container", map[string]any{"name": "api"}), func(s *signedRun) { s.RequestedBy = mem }), "needs an Owner or Admin"},
		{"unknown level", sr(a, next("start-container", map[string]any{"name": "api"}), func(s *signedRun) { s.Approval = "maybe" }), "unknown approval level"},
	}
	for _, c := range refused {
		if r := a.execute(c.run); r.Status != "refused" || !strings.Contains(r.Error, c.want) {
			t.Errorf("%s: %+v", c.name, r)
		}
	}
	if n := len(fe.calls); n != 0 {
		t.Fatalf("refused runs executed: %q", fe.calls)
	}

	ok := []actionRun{
		sr(a, next("isolate-server", nil), func(s *signedRun) { s.Approval = "second-person"; s.ApprovedBy = bob }),
		sr(a, next("isolate-server", nil)), // workspace lowered it to admins: the built-in's floor
		sr(a, next("flush-cache", map[string]any{"name": "redis"}), func(s *signedRun) { s.Approval = "second-person"; s.ApprovedBy = bob }),
		sr(a, next("delete-pod", map[string]any{"name": "web-1", "namespace": "prod"})),
	}
	for _, r := range ok {
		if res := a.execute(r); res.Status != "succeeded" {
			t.Errorf("run %d: %+v", r.RunID, res)
		}
	}

	// actions-targets narrows what may be touched.
	_ = os.WriteFile(filepath.Join(dir, "actions-targets"), []byte("# only these\ncontainer:web-*\nk8s-pod:prod/*\nbogus line\n"), 0o644)
	a.reg.reload(now.Add(2 * time.Minute))
	a.now = func() time.Time { return now.Add(2 * time.Minute) }
	q = a.now().Format(time.RFC3339)
	if r := a.execute(sr(a, next("start-container", map[string]any{"name": "api"}))); r.Status != "refused" || !strings.Contains(r.Error, "actions-targets") {
		t.Fatalf("out of scope: %+v", r)
	}
	if r := a.execute(sr(a, next("start-container", map[string]any{"name": "web-2"}))); r.Status != "succeeded" {
		t.Fatalf("in scope: %+v", r)
	}
	if r := a.execute(sr(a, next("delete-pod", map[string]any{"name": "x", "namespace": "prod"}))); r.Status != "succeeded" {
		t.Fatalf("pod in scope: %+v", r)
	}
	if r := a.execute(sr(a, next("isolate-server", nil))); r.Status != "refused" {
		t.Fatalf("server not listed: %+v", r)
	}
	if b := a.reg.block(true); b.Error == nil || !strings.Contains(*b.Error, "bogus line") {
		t.Fatalf("bad line not reported: %+v", b.Error)
	}
}

func TestKeyRotation(t *testing.T) {
	fe := &fakeExec{}
	a, now := testRunner(t, true, fe)
	q := now.Format(time.RFC3339)
	pub2 := testPriv2.Public().(ed25519.PublicKey)
	rot := func(signer ed25519.PrivateKey, next ed25519.PublicKey, retire int64) signedEnvelope {
		return *signWith(signer, rotationContext, keyRotation{
			V: 1, Type: "key-rotation", PublicKey: base64.StdEncoding.EncodeToString(next), KeyID: keyIDOf(next),
			PreviousKeyID: keyIDOf(signer.Public().(ed25519.PublicKey)), IssuedAt: now.Format(time.RFC3339Nano), RetireAfterSec: retire,
		})
	}

	// Signed by a key the agent doesn't trust: ignored.
	a.applyRotations([]signedEnvelope{rot(testPriv2, pub2, 0)})
	if r := a.execute(srWith(testPriv2, a, actionRun{RunID: 1, ActionID: "release-isolation", QueuedAt: q})); r.Status != "refused" {
		t.Fatalf("untrusted rotation applied: %+v", r)
	}
	// A rotation signed as a run doesn't count either.
	bad := rot(testPriv, pub2, 0)
	raw, _ := base64.StdEncoding.DecodeString(bad.Payload)
	bad.Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(testPriv, append([]byte(runContext), raw...)))
	a.applyRotations([]signedEnvelope{bad})
	if len(a.state.trustedKeys(a.pinned, now)) != 1 {
		t.Fatal("rotation with a run's signature applied")
	}

	// Signed by the pinned key: the new key is trusted, the old one for another hour.
	a.applyRotations([]signedEnvelope{rot(testPriv, pub2, 3600)})
	if r := a.execute(srWith(testPriv2, a, actionRun{RunID: 2, ActionID: "release-isolation", QueuedAt: q})); r.Status != "succeeded" {
		t.Fatalf("new key: %+v", r)
	}
	if r := a.execute(sr(a, actionRun{RunID: 3, ActionID: "release-isolation", QueuedAt: q})); r.Status != "succeeded" {
		t.Fatalf("old key within its hour: %+v", r)
	}
	later := now.Add(61 * time.Minute)
	a.now = func() time.Time { return later }
	q2 := later.Format(time.RFC3339)
	if r := a.execute(sr(a, actionRun{RunID: 4, ActionID: "release-isolation", QueuedAt: q2})); r.Status != "refused" || !strings.Contains(r.Error, "doesn't trust") {
		t.Fatalf("old key after retiring: %+v", r)
	}
	// Kept across a restart, and the retired built-in key stays retired.
	again := newActionRunner(&Config{APIKey: "test-key", ActionsFile: a.reg.file, ActionsPublicKey: testPubB64(), ActionsStateFile: a.state.file}, zap.NewNop(), "host-1")
	keys := again.state.trustedKeys(again.pinned, later)
	if _, ok := keys[keyIDOf(pub2)]; !ok || len(keys) != 1 {
		t.Fatalf("after restart: %v", keys)
	}
	// Re-sending the old rotation (signed by the retired key) changes nothing.
	again.applyRotations([]signedEnvelope{rot(testPriv, testPriv.Public().(ed25519.PublicKey), 0)})
	if len(again.state.trustedKeys(again.pinned, later)) != 1 {
		t.Fatal("retired key came back")
	}
}

func TestLocalActionsLog(t *testing.T) {
	fe := &fakeExec{}
	a, now := testRunner(t, true, fe)
	done := make(chan struct{}, 4)
	a.send = func(_ context.Context, r actionResult) error { done <- struct{}{}; return nil }
	q := now.Format(time.RFC3339)
	a.accept(context.Background(), []actionRun{
		sr(a, actionRun{RunID: 1, ActionID: "start-container", Params: map[string]any{"name": "api"}, QueuedAt: q}),
		{RunID: 2, ActionID: "kill-container", Params: map[string]any{"name": "api"}, QueuedAt: q},
	})
	<-done
	<-done
	f, err := os.Open(a.log.file)
	if err != nil {
		t.Fatal(err)
	}
	events := map[string]int{}
	var result, refused actionsLogEntry
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var e actionsLogEntry
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			t.Fatalf("not one JSON object per line: %s", sc.Text())
		}
		events[e.Event]++
		switch e.Event {
		case "result":
			result = e
		case "refused":
			refused = e
		}
	}
	f.Close()
	if events["received"] != 2 || events["result"] != 1 || events["refused"] != 1 {
		t.Fatalf("events: %v", events)
	}
	if result.RunID != 1 || result.Status != "succeeded" || result.RequestID == "" || result.RequestedBy == nil || result.RequestedBy.Name != "Ann" || result.Target == nil || result.Target.Name != "api" {
		t.Fatalf("result line: %+v", result)
	}
	if refused.RunID != 2 || !strings.Contains(refused.Error, "isn't signed") {
		t.Fatalf("refused line: %+v", refused)
	}

	// Rotation by size: the full file becomes actions.log.1.
	old := actionsLogMax
	actionsLogMax = 200
	defer func() { actionsLogMax = old }()
	a.log.write(actionsLogEntry{Event: "received", RunID: 3})
	if _, err := os.Stat(a.log.file + ".1"); err != nil {
		t.Fatalf("not rotated: %v", err)
	}
	if fi, _ := os.Stat(a.log.file); fi == nil || fi.Size() > 200 {
		t.Fatalf("new file: %+v", fi)
	}
}
