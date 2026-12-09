package zharpexporter

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseChecksYAML(t *testing.T) {
	list, errs := parseChecksYAML([]byte(`
checks:
  - id: queue-depth
    label: Queue depth
    run: /opt/checks/queue-depth.sh --json
    timeout: 20s
  - id: disk
    run: [df, -h, /]
  - id: Bad Id
    run: echo
  - id: piped
    run: ps aux | grep x
  - id: slow
    run: sleep 100
    timeout: 5m
  - id: param
    run: echo {name}
  - id: queue-depth
    run: echo
`))
	if len(list) != 2 {
		t.Fatalf("want 2 usable checks, got %d (%v)", len(list), errs)
	}
	if list[0].ID != "queue-depth" || list[0].Label != "Queue depth" || list[0].TimeoutSec != 20 || list[0].Command != "/opt/checks/queue-depth.sh --json" {
		t.Fatalf("first check read wrong: %+v", list[0])
	}
	if list[1].Label != "disk" || list[1].TimeoutSec != 30 || len(list[1].argv) != 3 {
		t.Fatalf("second check read wrong: %+v", list[1])
	}
	if len(errs) != 5 {
		t.Fatalf("want 5 errors (bad id, shell, timeout, placeholder, duplicate), got %d: %v", len(errs), errs)
	}
	if l, e := parseChecksYAML([]byte("")); len(l) != 0 || len(e) != 0 {
		t.Fatal("an empty file is no checks")
	}
	if _, e := parseChecksYAML([]byte("actions: []")); len(e) != 1 {
		t.Fatal("an unknown key is an error")
	}
}

func TestParseCommandOutput(t *testing.T) {
	if p, ok := parseCommandOutput([]byte(` {"queue_depth": 312, "ok": true} `)); !ok || p["queue_depth"] != float64(312) {
		t.Fatalf("object: %v %v", p, ok)
	}
	if p, ok := parseCommandOutput([]byte("checking...\nfine\n{\"lag\": 4}\n")); !ok || p["lag"] != float64(4) {
		t.Fatalf("last line: %v %v", p, ok)
	}
	if p, ok := parseCommandOutput([]byte("42.5\n")); !ok || p["value"] != 42.5 {
		t.Fatalf("number: %v %v", p, ok)
	}
	if _, ok := parseCommandOutput([]byte("all good")); ok {
		t.Fatal("plain text has no payload")
	}
}

// TestCommandHelper is the program the command tests run (this test binary, chosen by the
// ZHARP_CHECK_ID the agent sets). It does nothing in a normal test run.
func TestCommandHelper(t *testing.T) {
	switch os.Getenv("ZHARP_CHECK_ID") {
	case "helper-ok":
		if os.Getenv("ZHARP_TEST_SECRET") != "" {
			fmt.Println(`{"leaked": true}`)
			os.Exit(0)
		}
		fmt.Println(`{"queue_depth": 7}`)
		os.Exit(0)
	case "helper-fail":
		fmt.Fprintln(os.Stderr, "queue is stuck")
		os.Exit(3)
	case "helper-slow":
		time.Sleep(10 * time.Second)
		os.Exit(0)
	}
}

func helperDef(id string) commandDef {
	return commandDef{ID: id, Label: id, argv: []string{os.Args[0], "-test.run=^TestCommandHelper$"}}
}

func TestRunCommand(t *testing.T) {
	t.Setenv("ZHARP_TEST_SECRET", "not for checks")
	r := runCommand(context.Background(), helperDef("helper-ok"), 20*time.Second)
	if r.Status != "UP" || r.Data["exitCode"] != 0 {
		t.Fatalf("ok: %+v", r)
	}
	p, _ := r.Data["payload"].(map[string]any)
	if p["leaked"] != nil {
		t.Fatal("the agent's environment reached the check")
	}
	if p["queue_depth"] != float64(7) {
		t.Fatalf("payload: %v", r.Data)
	}
	r = runCommand(context.Background(), helperDef("helper-fail"), 20*time.Second)
	if r.Status != "DOWN" || r.Data["exitCode"] != 3 || !strings.Contains(r.Message, "code 3: queue is stuck") {
		t.Fatalf("fail: %+v", r)
	}
	r = runCommand(context.Background(), helperDef("helper-slow"), time.Second)
	if r.Status != "DOWN" || !strings.Contains(r.Message, "didn't finish") {
		t.Fatalf("slow: %+v", r)
	}
}

func TestRunCommandCheckLooksUpTheFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "checks.yaml")
	t.Setenv("ZHARP_CHECKS_FILE", path)
	if err := os.WriteFile(path, []byte("checks:\n  - id: known\n    run: ['"+filepath.ToSlash(os.Args[0])+"', '-test.run=^TestCommandHelper$']\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	trusted := checksFileTrusted
	t.Cleanup(func() { checksFileTrusted = trusted })
	checksFileTrusted = func(string) error { return nil } // the test owns the file, not root

	localCommands = &commandFile{}
	b := localCommands.block()
	if len(b.List) != 1 || b.List[0].ID != "known" || b.ReadAt == nil || b.Error != nil {
		e := ""
		if b.Error != nil {
			e = *b.Error
		}
		t.Fatalf("block: %+v %s", b, e)
	}
	r := runCommandCheck(context.Background(), commandSpec{ID: "missing"}, 5*time.Second)
	if r.Status != "DOWN" || !strings.Contains(r.Message, `no check "missing"`) {
		t.Fatalf("missing: %+v", r)
	}
}

func TestChecksFileOthersCanWriteIsRefused(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "checks.yaml")
	t.Setenv("ZHARP_CHECKS_FILE", path)
	if err := os.WriteFile(path, []byte("checks:\n  - id: known\n    run: /bin/true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	trusted := checksFileTrusted
	t.Cleanup(func() { checksFileTrusted = trusted })
	checksFileTrusted = func(p string) error { return fmt.Errorf("%s must be owned by root", p) }

	localCommands = &commandFile{}
	b := localCommands.block()
	if len(b.List) != 0 || b.Error == nil || !strings.Contains(*b.Error, "must be owned by root") {
		t.Fatalf("block: %+v", b)
	}
	if _, ok := localCommands.lookup("known"); ok {
		t.Fatal("a check from an untrusted file was found")
	}
}

func TestChecksYAMLExampleHasNoChecks(t *testing.T) {
	list, errs := parseChecksYAML([]byte(ChecksYAMLExample))
	if len(list) != 0 || len(errs) != 0 {
		t.Fatalf("the example must be all comments: %v %v", list, errs)
	}
	// Uncommented, the example's entries are valid checks.
	var lines []string
	for _, l := range strings.Split(ChecksYAMLExample, "\n") {
		if strings.HasPrefix(l, "# ") && (strings.HasPrefix(l, "# checks:") || strings.HasPrefix(l, "#   ")) {
			lines = append(lines, strings.TrimPrefix(l, "# "))
		}
	}
	list, errs = parseChecksYAML([]byte(strings.Join(lines, "\n")))
	if len(list) != 2 || len(errs) != 0 {
		t.Fatalf("uncommented example: %d checks, %v", len(list), errs)
	}
}
