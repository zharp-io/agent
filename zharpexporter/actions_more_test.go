package zharpexporter

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestCustomParamsParse(t *testing.T) {
	defs, errs := parseActionsYAML([]byte(`
actions:
  - id: restart-worker
    label: Restart queue worker
    run: ["/usr/bin/systemctl", "restart", "worker@{instance}"]
    params:
      instance: { type: enum, values: [1, 2, 3] }
    run_as: root
    approval: second-person
  - id: drain
    label: Drain queue
    run: /opt/drain.sh --queue {queue} --max {max}
    params:
      queue: { type: string, pattern: "[a-z]+", label: Queue }
      max: { type: int, min: 1, max: 100 }
  - id: undeclared
    label: x
    run: ["/bin/echo", "{nope}"]
  - id: program-placeholder
    label: x
    run: ["{prog}", "x"]
    params:
      prog: { type: enum, values: ["/bin/sh"] }
  - id: unused
    label: x
    run: ["/bin/true"]
    params:
      a: { type: enum, values: ["1"] }
  - id: bad-type
    label: x
    run: ["/bin/echo", "{a}"]
    params:
      a: { type: float }
  - id: stray-brace
    label: x
    run: ["/bin/echo", "{a}}"]
    params:
      a: { type: enum, values: ["1"] }
  - id: name-param
    label: x
    run: ["/bin/echo", "{name}"]
    params:
      name: { type: enum, values: ["1"] }
`))
	if len(defs) != 2 {
		t.Fatalf("want 2 good entries, got %d: %v", len(defs), errs)
	}
	for _, w := range []string{"undeclared", "program-placeholder", "unused", "bad-type", "stray-brace", "name-param"} {
		if !strings.Contains(strings.Join(errs, "\n"), w) {
			t.Errorf("no error for %s: %v", w, errs)
		}
	}
	w := defs[0]
	if w.RunAs != "root" || len(w.Params) != 1 || w.Params[0].Type != "enum" || !reflect.DeepEqual(w.Params[0].Values, []string{"1", "2", "3"}) {
		t.Fatalf("restart-worker: %+v", w)
	}
	if !reflect.DeepEqual(w.argv, []string{"/usr/bin/systemctl", "restart", "worker@{instance}"}) || w.Command != "/usr/bin/systemctl restart worker@{instance}" {
		t.Fatalf("argv: %q", w.argv)
	}
	d := defs[1]
	if d.RunAs != ActionsUser || d.Params[0].Name != "queue" || d.Params[1].Name != "max" || d.Params[0].Label != "Queue" {
		t.Fatalf("drain (order and defaults): %+v", d)
	}
	raw, _ := json.Marshal(d)
	if !strings.Contains(string(raw), `"params":[{"name":"queue","type":"string","label":"Queue","pattern":"[a-z]+"},{"name":"max","type":"int","min":1,"max":100}]`) {
		t.Fatalf("advertised params: %s", raw)
	}

	// Values: checked against the declaration, then each fills its placeholder as one argument.
	good, err := validateCustomParams(d, map[string]any{"queue": "payouts", "max": float64(10)})
	if err != nil {
		t.Fatal(err)
	}
	if got := fillArgv(d.argv, good); !reflect.DeepEqual(got, []string{"/opt/drain.sh", "--queue", "payouts", "--max", "10"}) {
		t.Fatalf("filled: %q", got)
	}
	for _, bad := range []map[string]any{
		{"queue": "payouts"},
		{"queue": "Pay outs", "max": float64(1)},
		{"queue": "-rf", "max": float64(1)},
		{"queue": "a;b", "max": float64(1)},
		{"queue": "a", "max": float64(101)},
		{"queue": "a", "max": "1e3"},
	} {
		if _, err := validateCustomParams(d, bad); err == nil {
			t.Errorf("accepted %v", bad)
		}
	}
	if _, err := validateCustomParams(w, map[string]any{"instance": "4"}); err == nil {
		t.Error("enum value outside the list accepted")
	}
	if v, err := validateCustomParams(w, map[string]any{"instance": float64(2)}); err != nil || v["instance"] != "2" {
		t.Errorf("enum number: %v %v", v, err)
	}
	if got := rootRunArgs(map[string]string{"b": "2", "a": "x y"}); !reflect.DeepEqual(got, []string{"a=x y", "b=2"}) {
		t.Errorf("root-run args: %q", got)
	}
}

func TestCustomParamsRun(t *testing.T) {
	fe := &fakeExec{}
	a, now := testRunner(t, true, fe)
	_ = os.WriteFile(a.reg.file, []byte(`
- id: restart-worker
  label: Restart queue worker
  run: ["/usr/bin/systemctl", "restart", "worker@{instance}"]
  params:
    instance: { type: enum, values: ["1", "2", "3"] }
  run_as: zharp
- id: restart-worker-root
  label: Restart queue worker as root
  run: ["/usr/bin/systemctl", "restart", "worker@{instance}"]
  params:
    instance: { type: enum, values: ["1", "2", "3"] }
  run_as: root
`), 0o644)
	a.reg.reload(now)
	q := now.Format(time.RFC3339)
	r := a.execute(sr(a, actionRun{RunID: 1, ActionID: "restart-worker", Params: map[string]any{"instance": "2"}, QueuedAt: q}))
	if r.Status != "succeeded" || !reflect.DeepEqual(fe.calls[len(fe.calls)-1], []string{"/usr/bin/systemctl", "restart", "worker@2"}) {
		t.Fatalf("run: %+v %q", r, fe.calls)
	}
	n := len(fe.calls)
	for i, p := range []map[string]any{{"instance": "4"}, {"instance": "2; reboot"}, {}, {"instance": "1", "extra": "x"}} {
		if r := a.execute(sr(a, actionRun{RunID: int64(10 + i), ActionID: "restart-worker", Params: p, QueuedAt: q})); r.Status != "refused" || !strings.Contains(r.Error, "Bad parameters") {
			t.Errorf("%v: %+v", p, r)
		}
	}
	if len(fe.calls) != n {
		t.Fatalf("refused runs executed: %q", fe.calls[n:])
	}
	r = a.execute(sr(a, actionRun{RunID: 20, ActionID: "restart-worker-root", Params: map[string]any{"instance": "3"}, QueuedAt: q}))
	if r.Status != "succeeded" || !reflect.DeepEqual(fe.calls[len(fe.calls)-1], []string{"sudo", "-n", a.self, "actions", "root-run", "restart-worker-root", "instance=3"}) {
		t.Fatalf("root: %+v %q", r, fe.calls[len(fe.calls)-1])
	}
}

const listUnits = `nginx.service                 loaded active   running A high performance web server
worker@2.service              loaded inactive dead    Queue worker 2
zharp-collector.service       loaded active   running Zharp agent
systemd-journald.service      loaded active   running Journal Service
ghost.service                 not-found inactive dead ghost.service
ssh.service                   loaded active   running OpenBSD Secure Shell server
`

func TestServiceActions(t *testing.T) {
	fe := &fakeExec{}
	a, now := testRunner(t, true, fe)
	a.systemd = func() bool { return true }
	a.exec = func(ctx context.Context, argv []string, tail bool, limit int) ([]byte, int, error) {
		if len(argv) > 1 && argv[1] == "list-units" {
			return []byte(listUnits), 0, nil
		}
		if len(argv) > 1 && argv[1] == "show" {
			return []byte("ActiveState=active\nSubState=running\n"), 0, nil
		}
		return fe.run(ctx, argv, tail, limit)
	}
	b := a.block()
	// block() lists the deployments in the background; let that finish so its call doesn't land
	// between the ones this test checks.
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		a.mu.Lock()
		busy := a.workloadsBusy
		a.mu.Unlock()
		if !busy {
			break
		}
	}
	var names []string
	for _, s := range b.Services {
		names = append(names, s.Name)
	}
	if !reflect.DeepEqual(names, []string{"nginx.service", "worker@2.service", "ssh.service"}) {
		t.Fatalf("services: %q", names)
	}
	q := now.Format(time.RFC3339)
	r := a.execute(sr(a, actionRun{RunID: 1, ActionID: "restart-service", Params: map[string]any{"name": "nginx"}, QueuedAt: q}))
	if r.Status != "succeeded" || !reflect.DeepEqual(fe.calls[len(fe.calls)-2], []string{"sudo", "-n", a.self, "actions", "root-service", "restart", "nginx.service"}) {
		t.Fatalf("restart: %+v %q", r, fe.calls)
	}
	if r.Steps[0].Text != "Restarting nginx.service" || r.Steps[len(r.Steps)-1].Text != "Now active (running)" {
		t.Fatalf("steps: %+v", r.Steps)
	}
	if r := a.execute(sr(a, actionRun{RunID: 2, ActionID: "start-service", Params: map[string]any{"name": "worker@2.service"}, QueuedAt: q})); r.Status != "succeeded" {
		t.Fatalf("start: %+v", r)
	}
	n := len(fe.calls)
	for i, c := range []struct{ id, name, want string }{
		{"restart-service", "postgres", "not one of the services"},
		{"restart-service", "zharp-collector", "agent's own"},
		{"restart-service", "systemd-journald", "operating system"},
		{"stop-service", "ssh", "lock everyone out"},
		{"restart-service", "nginx; reboot", "not a systemd service"},
		{"restart-service", "../x", "not a systemd service"},
	} {
		r := a.execute(sr(a, actionRun{RunID: int64(10 + i), ActionID: c.id, Params: map[string]any{"name": c.name}, QueuedAt: q}))
		if r.Status != "refused" || !strings.Contains(r.Error, c.want) {
			t.Errorf("%s %s: %+v", c.id, c.name, r)
		}
	}
	if len(fe.calls) != n {
		t.Fatalf("refused runs executed: %q", fe.calls[n:])
	}
	// restart is allowed on SSH, only stop isn't.
	if r := a.execute(sr(a, actionRun{RunID: 30, ActionID: "restart-service", Params: map[string]any{"name": "ssh"}, QueuedAt: q})); r.Status != "succeeded" {
		t.Fatalf("restart ssh: %+v", r)
	}
	// actions-targets narrows services too.
	_ = os.WriteFile(filepath.Join(filepath.Dir(a.reg.file), "actions-targets"), []byte("service:worker@*\n"), 0o644)
	a.reg.readAt = time.Time{}
	a.reg.reload(now)
	if r := a.execute(sr(a, actionRun{RunID: 31, ActionID: "restart-service", Params: map[string]any{"name": "nginx"}, QueuedAt: q})); r.Status != "refused" || !strings.Contains(r.Error, "actions-targets") {
		t.Fatalf("scope: %+v", r)
	}
	if r := a.execute(sr(a, actionRun{RunID: 32, ActionID: "restart-service", Params: map[string]any{"name": "worker@2"}, QueuedAt: q})); r.Status != "succeeded" {
		t.Fatalf("in scope: %+v", r)
	}
}

func TestServerKeyAndSignedResult(t *testing.T) {
	fe := &fakeExec{}
	a, now := testRunner(t, true, fe)
	b := a.block()
	if b.PublicKey == "" || b.KeyID == "" {
		t.Fatalf("no public key advertised: %+v", b)
	}
	raw, err := os.ReadFile(a.keyFile)
	if err != nil || strings.Contains(string(raw), b.PublicKey) {
		t.Fatalf("key file: %v", err)
	}
	if runtime.GOOS != "windows" {
		if fi, _ := os.Stat(a.keyFile); fi.Mode().Perm() != 0o600 {
			t.Fatalf("key file mode %v", fi.Mode().Perm())
		}
	}
	// The same key comes back after a restart; a broken file is an error, not a new key.
	k2, created, err := LoadOrCreateAgentKey(a.keyFile)
	if err != nil || created || k2.publicB64() != b.PublicKey {
		t.Fatalf("reload: %v %v", created, err)
	}
	broken := filepath.Join(t.TempDir(), "k")
	_ = os.WriteFile(broken, []byte("nope\n"), 0o600)
	if _, _, err := LoadOrCreateAgentKey(broken); err == nil {
		t.Fatal("broken key file accepted")
	}

	var got actionResult
	a.send = func(_ context.Context, r actionResult) error { got = r; return nil }
	res := a.execute(sr(a, actionRun{RunID: 5, ActionID: "release-isolation", QueuedAt: now.Format(time.RFC3339)}))
	a.deliver(context.Background(), res)
	if got.Signed == nil || got.Signed.KeyID != b.KeyID {
		t.Fatalf("not signed: %+v", got)
	}
	pub, _ := base64.StdEncoding.DecodeString(b.PublicKey)
	payload, _ := base64.StdEncoding.DecodeString(got.Signed.Payload)
	sig, _ := base64.StdEncoding.DecodeString(got.Signed.Sig)
	if !ed25519.Verify(pub, append([]byte(resultContext), payload...), sig) {
		t.Fatal("signature doesn't verify")
	}
	var p signedResultPayload
	if err := json.Unmarshal(payload, &p); err != nil || p.Type != "action-result" || p.RunID != 5 || p.ServerID != testServerID || p.WorkspaceID != testWorkspaceID ||
		p.Hostname != "host-1" || p.Result.Status != "succeeded" || !strings.HasPrefix(p.RequestID, "5.") || p.Result.Signed != nil {
		t.Fatalf("payload: %s", payload)
	}
	// A run signed by Zharp's key can't pass as this server's result, and the other way round.
	if ed25519.Verify(pub, append([]byte(runContext), payload...), sig) {
		t.Fatal("contexts not separated")
	}
}

func TestKubernetesAPI(t *testing.T) {
	var seen []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		seen = append(seen, r.Method+" "+r.URL.Path+" "+r.Header.Get("Content-Type")+" "+r.Header.Get("Authorization")+" "+string(body))
		if strings.Contains(r.URL.Path, "missing") {
			w.WriteHeader(404)
			_, _ = w.Write([]byte(`{"kind":"Status","message":"deployments.apps \"missing\" not found"}`))
			return
		}
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	kc := `apiVersion: v1
kind: Config
current-context: prod
contexts:
- name: prod
  context: { cluster: c1, user: u1 }
clusters:
- name: c1
  cluster: { server: "` + srv.URL + `", insecure-skip-tls-verify: true }
users:
- name: u1
  user: { token: secret-token }
`
	k, err := k8sFromKubeconfig([]byte(kc), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	for _, id := range []string{"restart-deployment", "delete-pod", "scale-to-zero"} {
		if err := k.k8sOp(context.Background(), id, "prod", "web", now); err != nil {
			t.Fatalf("%s: %v", id, err)
		}
	}
	want := []string{
		`PATCH /apis/apps/v1/namespaces/prod/deployments/web application/strategic-merge-patch+json Bearer secret-token {"spec":{"template":{"metadata":{"annotations":{"kubectl.kubernetes.io/restartedAt":"2026-12-08T10:00:00Z"}}}}}`,
		`DELETE /api/v1/namespaces/prod/pods/web  Bearer secret-token `,
		`PATCH /apis/apps/v1/namespaces/prod/deployments/web/scale application/merge-patch+json Bearer secret-token {"spec":{"replicas":0}}`,
	}
	if !reflect.DeepEqual(seen, want) {
		t.Fatalf("requests:\n%s", strings.Join(seen, "\n"))
	}
	if err := k.k8sOp(context.Background(), "restart-deployment", "prod", "missing", now); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("404: %v", err)
	}
	if _, err := k8sFromKubeconfig([]byte("current-context: x\n"), "."); err == nil {
		t.Fatal("no context accepted")
	}
}

func TestDockerLogsDemux(t *testing.T) {
	frame := func(stream byte, s string) []byte {
		return append([]byte{stream, 0, 0, 0, 0, 0, 0, byte(len(s))}, s...)
	}
	b := append(frame(1, "out line\n"), frame(2, "err line\n")...)
	if got := string(demuxDockerStream(b)); got != "out line\nerr line\n" {
		t.Fatalf("demux: %q", got)
	}
	if !looksMultiplexed(b) || looksMultiplexed([]byte("plain text output")) {
		t.Fatal("detection")
	}
}
