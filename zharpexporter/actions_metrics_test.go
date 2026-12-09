package zharpexporter

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestCPUAndMemoryParsing(t *testing.T) {
	first := []byte("cpu  100 0 100 700 100 0 0 0 0 0\ncpu0 50 0 50 350 50 0 0 0 0 0\n")
	second := []byte("cpu  190 0 190 710 110 0 0 0 0 0\n")
	// 200 jiffies passed, 20 of them idle (idle + iowait): 90% busy.
	if v, ok := cpuPercent(first, second); !ok || v != 90 {
		t.Fatalf("cpu: %v %v", v, ok)
	}
	if _, ok := cpuPercent(second, first); ok {
		t.Fatal("cpu going backwards is no reading")
	}
	if v, ok := memoryPercent([]byte("MemTotal:       1000 kB\nMemFree:  100 kB\nMemAvailable:    250 kB\n")); !ok || v != 75 {
		t.Fatalf("memory: %v %v", v, ok)
	}
	if _, ok := memoryPercent([]byte("MemTotal: 1000 kB\n")); ok {
		t.Fatal("no MemAvailable is no reading")
	}

	stats := `{"cpu_stats":{"cpu_usage":{"total_usage":3000},"system_cpu_usage":20000},
		"precpu_stats":{"cpu_usage":{"total_usage":1000},"system_cpu_usage":10000},
		"memory_stats":{"usage":600,"limit":1000,"stats":{"inactive_file":100}}}`
	r := parseDockerStats([]byte(stats))
	if r.CPU == nil || *r.CPU != 20 || r.Memory == nil || *r.Memory != 50 {
		t.Fatalf("docker stats: %+v", r)
	}
	if r := parseDockerStats([]byte(`{"cpu_stats":{},"precpu_stats":{},"memory_stats":{}}`)); !r.empty() {
		t.Fatalf("empty stats: %+v", r)
	}
}

func TestHostReadingFromProc(t *testing.T) {
	dir := t.TempDir()
	old := procRoot
	procRoot = dir
	t.Cleanup(func() { procRoot = old })
	_ = os.WriteFile(filepath.Join(dir, "meminfo"), []byte("MemTotal: 2000 kB\nMemAvailable: 500 kB\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "stat"), []byte("cpu  1 0 1 8 0 0 0 0 0 0\n"), 0o644)
	r := hostReading(context.Background())
	if r.Memory == nil || *r.Memory != 75 {
		t.Fatalf("memory: %+v", r)
	}
	// The same /proc/stat twice: no time passed, so no CPU figure.
	if r.CPU != nil {
		t.Fatalf("cpu without a delta: %v", *r.CPU)
	}
}

func TestMetricsScope(t *testing.T) {
	for id, want := range map[string]string{
		"restart-container": "container", "stop-container": "server", "restart-service": "server", "restart-deployment": "server",
		"reboot-server": "", "block-ips": "", "isolate-server": "",
	} {
		if got, _ := metricsScope(builtin(id), actionParams{Name: "api"}); got != want {
			t.Errorf("%s: %q, want %q", id, got, want)
		}
	}
}

func TestRunCarriesBeforeAndAfter(t *testing.T) {
	fe := &fakeExec{inspect: `[{"State":{"Status":"running","StartedAt":"2026-12-08T10:00:04.5Z","FinishedAt":"2026-12-08T10:00:04Z"}}]`}
	a, now := testRunner(t, true, fe)
	cpu := []float64{97, 9}
	var asked []string
	a.metrics = func(_ context.Context, scope, name string) (metricReading, bool) {
		asked = append(asked, scope+":"+name)
		v := cpu[0]
		cpu = cpu[1:]
		m := 40.0
		return metricReading{CPU: &v, Memory: &m}, true
	}
	r := a.execute(sr(a, actionRun{RunID: 31, ActionID: "restart-container", Params: map[string]any{"name": "api"}, QueuedAt: now.Format(time.RFC3339)}))
	if r.Status != "succeeded" || r.Metrics == nil || r.Metrics.Scope != "container" || r.Metrics.After == nil {
		t.Fatalf("result: %+v", r)
	}
	if *r.Metrics.Before.CPU != 97 || *r.Metrics.After.CPU != 9 {
		t.Fatalf("readings: before %v after %v", *r.Metrics.Before.CPU, *r.Metrics.After.CPU)
	}
	if !reflect.DeepEqual(asked, []string{"container:api", "container:api"}) {
		t.Fatalf("asked: %q", asked)
	}

	// A failed run keeps the reading before it and has none after.
	fe.fail = true
	asked = nil
	cpu = []float64{97, 9}
	r = a.execute(sr(a, actionRun{RunID: 32, ActionID: "restart-container", Params: map[string]any{"name": "api"}, QueuedAt: now.Format(time.RFC3339)}))
	if r.Status != "failed" || r.Metrics == nil || r.Metrics.After != nil || len(asked) != 1 {
		t.Fatalf("failed run: %+v (asked %q)", r, asked)
	}

	// A refused run is never read.
	asked = nil
	r = a.execute(sr(a, actionRun{RunID: 33, ActionID: "restart-container", Params: map[string]any{"name": "api;x"}, QueuedAt: now.Format(time.RFC3339)}))
	if r.Status != "refused" || r.Metrics != nil || len(asked) != 0 {
		t.Fatalf("refused run: %+v", r)
	}
}

func TestRebootServer(t *testing.T) {
	fe := &fakeExec{}
	a, now := testRunner(t, true, fe)
	def, ok := a.reg.lookup("reboot-server")
	if !ok || def.RunAs != "root" || def.Approval != "second-person" || def.Target != targetServer {
		t.Fatalf("reboot-server: %+v", def)
	}
	argv, err := buildArgv(def, actionParams{}, a.self, a.nft)
	if err != nil || !reflect.DeepEqual(argv, []string{"sudo", "-n", "/usr/local/bin/zharp-collector", "actions", "root-reboot"}) {
		t.Fatalf("argv: %q %v", argv, err)
	}
	q := now.Format(time.RFC3339)
	bob := &signedPerson{ID: 2, Name: "Bob", Role: "owner"}
	// Lowered to admins by the workspace: its floor. Not below.
	if r := a.execute(sr(a, actionRun{RunID: 41, ActionID: "reboot-server", QueuedAt: q}, func(s *signedRun) { s.Approval = "none" })); r.Status != "refused" {
		t.Fatalf("below its floor: %+v", r)
	}
	r := a.execute(sr(a, actionRun{RunID: 42, ActionID: "reboot-server", QueuedAt: q}, func(s *signedRun) { s.Approval = "second-person"; s.ApprovedBy = bob }))
	if r.Status != "succeeded" || r.Metrics != nil || !strings.Contains(r.Steps[len(r.Steps)-1].Text, "Reboot scheduled") {
		t.Fatalf("reboot: %+v", r)
	}
}

func TestZharpAIRequestsNeedAPerson(t *testing.T) {
	fe := &fakeExec{inspect: `[]`}
	a, now := testRunner(t, true, fe)
	q := now.Format(time.RFC3339)
	ai := &signedPerson{ID: 0, Name: "Zharp AI", Role: "ai"}
	bob := &signedPerson{ID: 2, Name: "Bob", Role: "owner"}
	mem := &signedPerson{ID: 3, Name: "Mo", Role: "member"}
	for i, mod := range []func(*signedRun){
		func(s *signedRun) { s.RequestedBy = ai },                                            // none, nobody approved
		func(s *signedRun) { s.RequestedBy = ai; s.Approval = "admins" },                     // admins, nobody approved
		func(s *signedRun) { s.RequestedBy = ai; s.Approval = "admins"; s.ApprovedBy = mem }, // approved by a member
	} {
		r := a.execute(sr(a, actionRun{RunID: int64(51 + i), ActionID: "start-container", Params: map[string]any{"name": "api"}, QueuedAt: q}, mod))
		if r.Status != "refused" || !strings.Contains(r.Error, "Zharp AI") {
			t.Errorf("case %d: %+v", i, r)
		}
	}
	r := a.execute(sr(a, actionRun{RunID: 60, ActionID: "start-container", Params: map[string]any{"name": "api"}, QueuedAt: q}, func(s *signedRun) {
		s.RequestedBy = ai
		s.Approval = "admins"
		s.ApprovedBy = bob
	}))
	if r.Status != "succeeded" {
		t.Fatalf("approved by an owner: %+v", r)
	}
	// Second-person: Zharp AI counts as the asker, so an Owner approving is the second person.
	r = a.execute(sr(a, actionRun{RunID: 61, ActionID: "isolate-server", QueuedAt: q}, func(s *signedRun) {
		s.RequestedBy = ai
		s.Approval = "second-person"
		s.ApprovedBy = bob
	}))
	if r.Status != "succeeded" {
		t.Fatalf("second person: %+v", r)
	}
}

func TestParseDeployments(t *testing.T) {
	body := []byte(`{"items":[
		{"metadata":{"name":"web","namespace":"prod"},"spec":{"replicas":3},"status":{"readyReplicas":2}},
		{"metadata":{"name":"api","namespace":"prod"},"spec":{},"status":{}},
		{"metadata":{"name":"Bad_Name","namespace":"prod"},"spec":{"replicas":1}},
		{"metadata":{"name":"cron","namespace":"default"},"spec":{"replicas":0}}]}`)
	got := parseDeployments(body)
	want := []workloadInfo{
		{Kind: "k8s-deployment", Namespace: "default", Name: "cron", Replicas: 0},
		{Kind: "k8s-deployment", Namespace: "prod", Name: "api", Replicas: 1},
		{Kind: "k8s-deployment", Namespace: "prod", Name: "web", Replicas: 3, Ready: 2},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("deployments: %+v", got)
	}
}
