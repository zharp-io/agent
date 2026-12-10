package zharpexporter

// Block IPs and Unblock IPs on macOS, with pf (the packet filter macOS ships).
//
// The addresses go in a pf table, <zharp_block>, in the anchor com.apple/zharp, whose one rule
// drops everything they send to this Mac:
//
//	sudo pfctl -a com.apple/zharp -s rules             what the anchor does
//	sudo pfctl -a com.apple/zharp -t zharp_block -T show   what is blocked
//
// Why under com.apple/: the stock /etc/pf.conf already evaluates every anchor under
// "com.apple/*", so the block list needs no change to the Mac's own pf.conf, which macOS updates
// rewrite anyway. If pf has no rules loaded at all (pf.conf was never loaded since boot), the agent
// loads /etc/pf.conf as it is, unchanged; if the loaded rules don't evaluate com.apple/* (someone
// wrote their own), it refuses and says what to add rather than change anyone's rules.
//
// pf may be off (it is, on a stock Mac). The agent turns it on with `pfctl -E`, which takes a
// reference on pf rather than switching it on for good, keeps the reference's token, and gives it
// back (`pfctl -X <token>`) when the last block ends: pf is then as it was.
//
// pf tables don't expire entries and don't survive a reboot, so the agent keeps each block's end
// in /var/lib/zharp-collector/blocked-ips.json (the same file and rules as Windows), removes the
// ones whose time is up, and puts back the ones still running when pf lost them (a reboot, a
// reload of pf.conf): when it starts and every minute after.
//
// Plain Go that runs pfctl through the runner's exec, so the tests check it on every system.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"go.uber.org/zap"
)

const (
	// PfAnchor is the pf anchor Block IPs loads its rule into.
	PfAnchor = "com.apple/zharp"
	// PfTable is the table of blocked addresses in it.
	PfTable = "zharp_block"
	// PfRulesFile is the anchor's rules, written by `actions enable` (and by the agent when it's
	// missing). Root-owned.
	PfRulesFile = "/etc/zharp/block.pf"
	// PfTokenFile keeps the token of the pf reference the agent took (pfctl -E).
	PfTokenFile = "/var/lib/zharp-collector/pf-token"

	pfctlPath  = "/sbin/pfctl"
	pfConfPath = "/etc/pf.conf"
)

// PfRules is what PfRulesFile holds.
const PfRules = `# Written by ` + "`zharp-collector actions enable`" + `. Zharp's "Block IPs" adds addresses to the table
# below; the agent loads this into the pf anchor ` + PfAnchor + ` when it isn't loaded yet.
# The stock /etc/pf.conf evaluates every anchor under com.apple/, so nothing else changes.
#   What is blocked:  sudo pfctl -a ` + PfAnchor + ` -t ` + PfTable + ` -T show
#   Unblock one:      sudo pfctl -a ` + PfAnchor + ` -t ` + PfTable + ` -T delete 203.0.113.7
#   Unblock all:      sudo pfctl -a ` + PfAnchor + ` -t ` + PfTable + ` -T flush
# The agent removes each block when it ends, and puts back blocks still running after a reboot.
table <` + PfTable + `> persist
block drop in quick from <` + PfTable + `> to any
`

// pfRulesWriter writes PfRulesFile; tests point it elsewhere.
var pfRulesWriter = func() error {
	if err := os.MkdirAll("/etc/zharp", 0o755); err != nil {
		return err
	}
	tmp := PfRulesFile + ".new"
	if err := os.WriteFile(tmp, []byte(PfRules), 0o644); err != nil {
		return err
	}
	_ = os.Chown(tmp, 0, 0)
	_ = os.Chmod(tmp, 0o644)
	return os.Rename(tmp, PfRulesFile)
}

// pfRulesTrusted checks PfRulesFile before pf loads it as root; tests use their own files.
var pfRulesTrusted = checkRootOwned

// pfFiles are where the agent reads and writes pf's rules file and token; tests use their own.
var pfFiles = struct{ rules, token, conf string }{PfRulesFile, PfTokenFile, pfConfPath}

// pfTableArgv is `pfctl -a com.apple/zharp -t zharp_block -T <verb> <ips...>` for validated addresses.
func pfTableArgv(verb string, ips []string) ([]string, error) {
	argv := []string{pfctlPath, "-a", PfAnchor, "-t", PfTable, "-T", verb}
	for _, ip := range ips {
		if !firewallAddrRe.MatchString(ip) {
			return nil, fmt.Errorf("%q is not an IP address or range", ip)
		}
		argv = append(argv, ip)
	}
	return argv, nil
}

var (
	pfTokenRe  = regexp.MustCompile(`Token\s*:\s*(\d+)`)
	pfAppleRe  = regexp.MustCompile(`(?m)^\s*anchor\s+"com\.apple/\*"`)
	pfEnabledR = regexp.MustCompile(`(?m)^Status:\s*Enabled`)
)

// pfctl runs pfctl; its output is returned whatever happens (pfctl writes its notes to stderr).
func (a *actionRunner) pfctl(ctx context.Context, args ...string) (string, error) {
	out, code, err := a.exec(ctx, append([]string{pfctlPath}, args...), true, 64*1024)
	if err == nil && code != 0 {
		err = fmt.Errorf("exit %d", code)
	}
	return string(out), err
}

// pfEnsure gets pf ready to block: the main rules evaluate com.apple/*, the anchor's rule is
// loaded, and pf is on. step reports what it changed.
func (a *actionRunner) pfEnsure(ctx context.Context, step func(string)) error {
	main, err := a.pfctl(ctx, "-s", "rules")
	if err != nil {
		return fmt.Errorf("pfctl -s rules: %s", lastOutputLine(main))
	}
	if !pfAppleRe.MatchString(main) {
		if strings.TrimSpace(pfRuleLines(main)) != "" {
			return errors.New(`pf's loaded rules don't evaluate the anchor "com.apple/*", so the block list would be ignored. Add the line anchor "com.apple/*" to your pf rules (the stock /etc/pf.conf has it) and load them again`)
		}
		conf, err := os.ReadFile(pfFiles.conf)
		if err != nil || !pfAppleRe.Match(conf) {
			return errors.New(`pf has no rules loaded and /etc/pf.conf doesn't evaluate the anchor "com.apple/*" (the stock one does): add anchor "com.apple/*" to it, then try again`)
		}
		if out, err := a.pfctl(ctx, "-f", pfFiles.conf); err != nil {
			return fmt.Errorf("pfctl -f %s: %s", pfFiles.conf, lastOutputLine(out))
		}
		step("Loaded " + pfFiles.conf + " (unchanged): pf had no rules, and it is what evaluates the com.apple/ anchors")
	}
	rules, _ := a.pfctl(ctx, "-a", PfAnchor, "-s", "rules")
	if !strings.Contains(rules, PfTable) {
		if err := pfRulesTrusted(pfFiles.rules); err != nil {
			if _, serr := os.Stat(pfFiles.rules); serr == nil {
				return fmt.Errorf("%s isn't loaded: %v", pfFiles.rules, err)
			}
			if err := pfRulesWriter(); err != nil {
				return fmt.Errorf("write %s: %v", pfFiles.rules, err)
			}
		}
		if out, err := a.pfctl(ctx, "-a", PfAnchor, "-f", pfFiles.rules); err != nil {
			return fmt.Errorf("pfctl -a %s -f %s: %s", PfAnchor, pfFiles.rules, lastOutputLine(out))
		}
		step("Loaded the block rule into the pf anchor " + PfAnchor)
	}
	info, _ := a.pfctl(ctx, "-s", "info")
	if !pfEnabledR.MatchString(info) {
		out, err := a.pfctl(ctx, "-E")
		m := pfTokenRe.FindStringSubmatch(out)
		if err != nil || m == nil {
			return fmt.Errorf("pfctl -E: %s", lastOutputLine(out))
		}
		if err := os.WriteFile(pfFiles.token, []byte(m[1]+"\n"), 0o600); err != nil {
			a.logger.Warn("actions: pf is on, and its token couldn't be kept; it stays on when the blocks end", zap.Error(err))
		}
		step("Turned pf on (pfctl -E): it goes back to off when the last block ends")
	}
	return nil
}

// pfRuleLines drops the notes pfctl prints (ALTQ and -f warnings) from its rule listing.
func pfRuleLines(out string) string {
	var keep []string
	for _, l := range strings.Split(out, "\n") {
		t := strings.TrimSpace(l)
		if t == "" || strings.HasPrefix(t, "No ALTQ") || strings.HasPrefix(t, "ALTQ") || strings.HasPrefix(t, "pfctl:") {
			continue
		}
		keep = append(keep, t)
	}
	return strings.Join(keep, "\n")
}

// pfQuiet is pfctl's output without the two lines about ALTQ it prints on every run on a Mac.
func pfQuiet(out string) string {
	var keep []string
	for _, l := range strings.SplitAfter(out, "\n") {
		if t := strings.TrimSpace(l); strings.HasPrefix(t, "No ALTQ support") || strings.HasPrefix(t, "ALTQ related functions") {
			continue
		}
		keep = append(keep, l)
	}
	return strings.Join(keep, "")
}

// pfRelease gives back the pf reference the agent took, if it holds one: pf goes back to how it
// was (off, unless something else holds it on).
func (a *actionRunner) pfRelease(ctx context.Context) string {
	raw, err := os.ReadFile(pfFiles.token)
	if err != nil {
		return ""
	}
	_ = os.Remove(pfFiles.token)
	tok := strings.TrimSpace(string(raw))
	if !regexp.MustCompile(`^\d+$`).MatchString(tok) {
		return ""
	}
	// A token from before a reboot is no longer valid: pfctl says so, and there is nothing to undo.
	if _, err := a.pfctl(ctx, "-X", tok); err != nil {
		return ""
	}
	return "Gave back the agent's hold on pf (pfctl -X): it is as it was before the first block"
}

// pfShow is what is in the table now.
func (a *actionRunner) pfShow(ctx context.Context) map[string]bool {
	out, err := a.pfctl(ctx, "-a", PfAnchor, "-t", PfTable, "-T", "show")
	m := map[string]bool{}
	if err != nil {
		return m
	}
	for _, l := range strings.Split(out, "\n") {
		if t := strings.TrimSpace(l); firewallAddrRe.MatchString(t) {
			m[t] = true
		}
	}
	return m
}

// runMacBlock runs Block IPs or Unblock IPs with pf and keeps the blocks' ends.
func (a *actionRunner) runMacBlock(ctx context.Context, def actionDef, p actionParams, res *actionResult,
	step func(time.Time, string), finish func(string, string) actionResult, timedOut func() actionResult) actionResult {
	a.blocks.run.Lock()
	defer a.blocks.run.Unlock()
	fail := func(msg string) actionResult {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return timedOut()
		}
		step(a.now(), "Failed: "+msg)
		return finish("failed", msg)
	}
	note := func(s string) { step(a.now(), s) }
	remove := def.ID == "unblock-ips"
	verb := "add"
	if remove {
		verb = "delete"
	} else if err := a.pfEnsure(ctx, note); err != nil {
		return fail(err.Error())
	}
	argv, err := pfTableArgv(verb, p.IPs)
	if err != nil {
		step(a.now(), "Refused: "+err.Error())
		return finish("refused", err.Error())
	}
	step(a.now(), "Running "+strings.Join(argv, " "))
	out, code, err := a.exec(ctx, argv, true, maxCaptureBytes)
	res.Output = tailUTF8([]byte(pfQuiet(string(out))), maxOutputBytes)
	if code >= 0 {
		res.ExitCode = &code
	}
	// Unblocking when the table isn't there (a reboot, nothing blocked yet) leaves nothing blocked: fine.
	if (err != nil || code != 0) && !(remove && strings.Contains(string(out), "does not exist")) {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return timedOut()
		}
		msg := lastOutputLine(res.Output)
		if msg == "" && err != nil {
			msg = err.Error()
		}
		step(a.now(), fmt.Sprintf("Failed (exit %d): %s", code, msg))
		return finish("failed", msg)
	}
	zero := 0
	res.ExitCode = &zero
	if err := a.blocks.record(p.IPs, remove, p.BlockHours, a.now()); err != nil {
		msg := "pf changed, but the agent couldn't note when the blocks end (" + err.Error() + "); see sudo pfctl -a " + PfAnchor + " -t " + PfTable + " -T show"
		step(a.now(), msg)
		return finish("failed", msg)
	}
	step(a.now(), doneText(def, p))
	if remove && len(a.blocks.active(a.now())) == 0 {
		if s := a.pfRelease(ctx); s != "" {
			step(a.now(), s)
		}
	}
	return finish("succeeded", "")
}

// sweepMacBlocks removes the blocks that have ended and, while actions are on, puts back the ones
// still running that pf lost (a reboot, a reload of pf's rules). At the first call (the agent
// starting) and then once a minute.
func (a *actionRunner) sweepMacBlocks() {
	b := a.blocks
	now := a.now()
	b.mu.Lock()
	due := b.lastSweep.IsZero() || now.Sub(b.lastSweep) >= blocksSweepEvery
	if due {
		b.lastSweep = now
	}
	b.mu.Unlock()
	if !due {
		return
	}
	b.run.Lock()
	defer b.run.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	var problems []string
	if ended := b.expired(now); len(ended) > 0 {
		argv, err := pfTableArgv("delete", ended)
		if err == nil {
			var out []byte
			var code int
			out, code, err = a.exec(ctx, argv, true, 4096)
			if (err != nil || code != 0) && !strings.Contains(string(out), "does not exist") {
				err = fmt.Errorf("%s", lastOutputLine(string(out)))
			} else {
				err = nil
			}
		}
		if err == nil {
			err = b.record(ended, true, 0, now)
		}
		if err != nil {
			problems = append(problems, "remove ended blocks: "+err.Error())
		} else {
			a.logger.Info("actions: blocks ended, removed from pf", zap.Strings("ips", ended))
		}
	}
	active := b.active(now)
	if len(active) == 0 {
		a.pfRelease(ctx)
	} else if a.enabled() {
		have := a.pfShow(ctx)
		var missing []string
		for _, ip := range active {
			if !have[ip] {
				missing = append(missing, ip)
			}
		}
		if len(missing) > 0 {
			err := a.pfEnsure(ctx, func(string) {})
			if err == nil {
				var argv []string
				if argv, err = pfTableArgv("add", missing); err == nil {
					var out []byte
					var code int
					if out, code, err = a.exec(ctx, argv, true, 4096); err == nil && code != 0 {
						err = errors.New(lastOutputLine(string(out)))
					}
				}
			}
			if err != nil {
				problems = append(problems, "put back blocks pf lost: "+err.Error())
			} else {
				a.logger.Info("actions: blocks put back in pf", zap.Strings("ips", missing))
			}
		}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	switch {
	case len(problems) > 0 && !b.warned:
		b.warned = true
		a.logger.Warn("actions: pf blocks: " + strings.Join(problems, "; ") + "; trying again every minute")
	case len(problems) == 0:
		b.warned = false
	}
}

// active are the addresses whose block hasn't ended, sorted.
func (b *blockList) active(now time.Time) []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []string
	for ip, e := range b.load() {
		if e.Until == nil || now.Before(*e.Until) {
			out = append(out, ip)
		}
	}
	sort.Strings(out)
	return out
}
