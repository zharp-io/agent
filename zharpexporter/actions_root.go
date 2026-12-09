package zharpexporter

// The root side of root actions. The agent runs as its own unprivileged user; sudoers (written
// by `zharp-collector actions enable`) lets it run only the fixed nft commands and this binary's
// `actions root-block <ips>` and `actions root-run <id>`. Those re-check everything as root —
// actions are on, the addresses parse, the id is in the root-owned actions.yaml with run_as root
// — so a compromised agent user still can't run anything the server's owner didn't write down.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"strings"
	"time"
)

// rootActionsAllowed: the marker `actions enable` writes. ZHARP_ACTIONS in the environment
// doesn't count here: sudo resets the environment, and the marker is what root wrote.
func rootActionsAllowed() error {
	if !actionsSupported() {
		return errors.New("actions run on Linux servers only")
	}
	if _, err := os.Stat(ActionsMarker); err != nil {
		return errors.New("actions are turned off on this server (sudo zharp-collector actions enable)")
	}
	return nil
}

// RootBlock adds addresses to the deny sets, creating the zharp table from block.nft first if
// it isn't loaded (after a reboot). Leading flags: --hours=N (0 = until removed; 24 when missing)
// and --remove (unblock instead). Returns nft's exit code.
func RootBlock(args []string) (int, error) {
	if err := rootActionsAllowed(); err != nil {
		return 1, err
	}
	hours, remove, rest, err := parseBlockFlags(args)
	if err != nil {
		return 1, err
	}
	ips, err := ValidateBlockIPs(rest)
	if err != nil {
		return 1, err
	}
	nft := NftPath()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	loaded := exec.CommandContext(ctx, nft, "list", "table", "inet", BlockTable).Run() == nil
	if remove {
		if !loaded {
			return 0, nil // nothing is blocked
		}
		v4, v6 := SplitIPFamilies(ips)
		for _, set := range []struct {
			name string
			ips  []string
		}{{"deny", v4}, {"deny6", v6}} {
			for _, ip := range set.ips {
				// One at a time: an address that isn't in the set (expired, never added) is not an error.
				_ = exec.CommandContext(ctx, nft, "delete", "element", "inet", BlockTable, set.name, "{", ip, "}").Run()
			}
		}
		return 0, nil
	}
	if loaded && !setHasTimeout(ctx, nft) {
		// A table from before blocks expired: reload it with the timeout flag. Its addresses go
		// back in without an expiry, as they were.
		old := listSetElements(ctx, nft)
		if code, err := runInherit(ctx, []string{nft, "delete", "table", "inet", BlockTable}); err != nil {
			return code, err
		}
		loaded = false
		defer func() {
			if len(old) > 0 {
				v4, v6 := SplitIPFamilies(old)
				for _, set := range []struct {
					name string
					ips  []string
				}{{"deny", v4}, {"deny6", v6}} {
					if len(set.ips) > 0 {
						_, _ = runInherit(ctx, RootBlockArgv(nft, set.name, set.ips))
					}
				}
			}
		}()
	}
	if !loaded {
		if code, err := runInherit(ctx, []string{nft, "-f", BlockFile}); err != nil {
			return code, fmt.Errorf("load %s: %w", BlockFile, err)
		}
	}
	timeout := ""
	if hours > 0 {
		timeout = fmt.Sprintf("%dh", hours)
	}
	v4, v6 := SplitIPFamilies(ips)
	for _, set := range []struct {
		name string
		ips  []string
	}{{"deny", v4}, {"deny6", v6}} {
		if len(set.ips) == 0 {
			continue
		}
		if code, err := runInherit(ctx, RootBlockArgv(nft, set.name, set.ips, timeout)); err != nil {
			return code, err
		}
	}
	return 0, nil
}

// parseBlockFlags reads root-block's leading flags; the rest are addresses.
func parseBlockFlags(args []string) (hours int, remove bool, rest []string, err error) {
	hours = DefaultBlockHours
	for len(args) > 0 && strings.HasPrefix(args[0], "--") {
		switch a := args[0]; {
		case a == "--remove":
			remove = true
		case strings.HasPrefix(a, "--hours="):
			h, e := strconv.Atoi(strings.TrimPrefix(a, "--hours="))
			if e != nil || h < 0 || h > MaxBlockHours {
				return 0, false, nil, fmt.Errorf("hours must be 0 to %d", MaxBlockHours)
			}
			hours = h
		default:
			return 0, false, nil, fmt.Errorf("unknown flag %q", a)
		}
		args = args[1:]
	}
	return hours, remove, args, nil
}

// setHasTimeout: whether the loaded deny set was created with the timeout flag.
func setHasTimeout(ctx context.Context, nft string) bool {
	out, err := exec.CommandContext(ctx, nft, "list", "set", "inet", BlockTable, "deny").Output()
	return err == nil && strings.Contains(string(out), "timeout")
}

// listSetElements returns what's in both deny sets now (addresses and ranges, as nft prints them).
func listSetElements(ctx context.Context, nft string) []string {
	var all []string
	for _, set := range []string{"deny", "deny6"} {
		out, err := exec.CommandContext(ctx, nft, "list", "set", "inet", BlockTable, set).Output()
		if err != nil {
			continue
		}
		all = append(all, parseSetElements(string(out))...)
	}
	ips, err := ValidateBlockIPs(all)
	if err != nil {
		return nil
	}
	return ips
}

// parseSetElements reads `elements = { a, b-c, d timeout 1h expires 5m }` from `nft list set`.
// Ranges printed as a-b are skipped (nft prints CIDRs as such when they line up).
func parseSetElements(out string) []string {
	i := strings.Index(out, "elements = {")
	if i < 0 {
		return nil
	}
	body := out[i+len("elements = {"):]
	if j := strings.Index(body, "}"); j >= 0 {
		body = body[:j]
	}
	var ips []string
	for _, part := range strings.Split(body, ",") {
		f := strings.Fields(part)
		if len(f) == 0 || strings.Contains(f[0], "-") {
			continue
		}
		ips = append(ips, f[0])
	}
	return ips
}

// RootBlockArgv is `nft add element inet zharp <set> { a timeout 24h, b timeout 24h }` as separate
// arguments; no timeout means the addresses stay until removed.
func RootBlockArgv(nft, set string, ips []string, timeout ...string) []string {
	t := ""
	if len(timeout) > 0 {
		t = timeout[0]
	}
	argv := []string{nft, "add", "element", "inet", BlockTable, set, "{"}
	for i, ip := range ips {
		if t != "" {
			argv = append(argv, ip, "timeout")
			ip = t
		}
		if i < len(ips)-1 {
			ip += ","
		}
		argv = append(argv, ip)
	}
	return append(argv, "}")
}

// RootRun runs a custom action whose run_as is root or another account (zharp-actions by
// default), from /etc/zharp/actions.yaml (always that file: the path in the agent's config is not
// trusted here). The file must be owned by root and not writable by anyone else. args are the
// action's params as name=value; each is checked again against the file's declaration before it
// fills its placeholder. For any run_as but root the command runs as that user, with only its own
// group and a clean environment. Returns the command's exit code.
func RootRun(id string, args []string) (int, error) {
	if err := rootActionsAllowed(); err != nil {
		return 1, err
	}
	if !customIDRe.MatchString(id) {
		return 1, fmt.Errorf("%q is not an action id", id)
	}
	if err := checkRootOwned(ActionsFile); err != nil {
		return 1, err
	}
	data, err := os.ReadFile(ActionsFile)
	if err != nil {
		return 1, err
	}
	defs, _ := parseActionsYAML(data)
	for _, d := range defs {
		if d.ID != id {
			continue
		}
		if d.RunAs == AgentRunAs {
			return 1, fmt.Errorf("%s runs as the agent's own user, not through the root helper", id)
		}
		given := map[string]any{}
		for _, a := range args {
			k, v, ok := strings.Cut(a, "=")
			if !ok {
				return 1, fmt.Errorf("%q is not name=value", a)
			}
			if _, dup := given[k]; dup {
				return 1, fmt.Errorf("%s is given twice", k)
			}
			given[k] = v
		}
		if err := checkParamNames(actionDef{ID: d.ID, Params: d.Params}, given); err != nil {
			return 1, err
		}
		values, err := validateCustomParams(d, given)
		if err != nil {
			return 1, err
		}
		argv := fillArgv(d.argv, values)
		ctx, cancel := context.WithTimeout(context.Background(), d.timeout())
		defer cancel()
		if d.RunAs == "root" {
			return runInherit(ctx, argv)
		}
		u, err := user.Lookup(d.RunAs)
		if err != nil {
			if d.RunAs == ActionsUser {
				return 1, fmt.Errorf("the %s user doesn't exist on this server (sudo zharp-collector actions enable creates it)", ActionsUser)
			}
			return 1, fmt.Errorf("run_as %s: no such user on this server", d.RunAs)
		}
		if u.Uid == "0" {
			return 1, fmt.Errorf("run_as %s is root; write run_as: root to mean that", d.RunAs)
		}
		return runInheritAs(ctx, argv, u)
	}
	return 1, fmt.Errorf("no action %q in %s", id, ActionsFile)
}

// runInheritAs runs argv as another user: its uid and primary group only, from /, with a
// minimal environment (sudo has already reset the caller's).
func runInheritAs(ctx context.Context, argv []string, u *user.User) (int, error) {
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	killGroupOnCancel(cmd)
	if err := runAsUser(cmd, u); err != nil {
		return 1, err
	}
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/", "USER=" + u.Username, "LOGNAME=" + u.Username, "LANG=C.UTF-8"}
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	cmd.WaitDelay = 2 * time.Second
	err := cmd.Run()
	code := -1
	if cmd.ProcessState != nil {
		code = cmd.ProcessState.ExitCode()
	}
	if code == 0 && err == nil {
		return 0, nil
	}
	if code < 0 {
		code = 1
	}
	return code, err
}

func runInherit(ctx context.Context, argv []string) (int, error) {
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	killGroupOnCancel(cmd)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	cmd.WaitDelay = 2 * time.Second
	err := cmd.Run()
	code := -1
	if cmd.ProcessState != nil {
		code = cmd.ProcessState.ExitCode()
	}
	if code == 0 && err == nil {
		return 0, nil
	}
	if code < 0 {
		code = 1
	}
	return code, err
}

// RebootDelay is how long after reboot-server the reboot starts on a systemd host, so the agent
// can send its result first. Without systemd, shutdown's own minimum (one minute) applies.
const RebootDelay = 15 * time.Second

// RootReboot schedules a reboot of this server (reboot-server): a transient systemd timer that
// runs `systemctl reboot` RebootDelay from now, or `shutdown -r +1` without systemd. It returns
// at once, so the agent reports the run before the server goes down.
func RootReboot() (int, error) {
	if err := rootActionsAllowed(); err != nil {
		return 1, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if hasSystemd() {
		run := "/usr/bin/systemd-run"
		if _, err := os.Stat(run); err != nil {
			if p, err := exec.LookPath("systemd-run"); err == nil {
				run = p
			}
		}
		fmt.Printf("Rebooting in %d s\n", int(RebootDelay/time.Second))
		return runInherit(ctx, []string{
			run, "--quiet", "--collect",
			"--unit=zharp-reboot-" + strconv.FormatInt(time.Now().Unix(), 10),
			"--description=Reboot asked for from Zharp",
			"--on-active=" + strconv.Itoa(int(RebootDelay/time.Second)) + "s",
			"--timer-property=AccuracySec=1s",
			SystemctlPath(), "reboot",
		})
	}
	shutdown := "/sbin/shutdown"
	if _, err := os.Stat(shutdown); err != nil {
		if p, err := exec.LookPath("shutdown"); err == nil {
			shutdown = p
		}
	}
	fmt.Println("Rebooting in 1 minute")
	return runInherit(ctx, []string{shutdown, "-r", "+1", "Reboot asked for from Zharp"})
}
