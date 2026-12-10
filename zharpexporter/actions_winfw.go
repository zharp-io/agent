package zharpexporter

// Block IPs and Unblock IPs on Windows: one inbound block rule per address in Windows Firewall,
// in the rule group "Zharp", named Zharp-Block-<address>. They are made and removed with
// PowerShell's NetSecurity cmdlets (New-NetFirewallRule, Remove-NetFirewallRule): netsh can't put
// a rule in a group, and the group is what lets someone see and audit them all at once:
//
//	Get-NetFirewallRule -Group Zharp
//
// Windows Firewall rules don't expire, so the agent keeps each block's end in
// %ProgramData%\Zharp\state\blocked-ips.json and removes the rules whose time is up, when it
// starts and every minute after. A block with 0 hours stays until someone unblocks it.
//
// Plain Go that runs PowerShell through the runner's exec, so the tests check it on every system.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"go.uber.org/zap"
)

// FirewallGroup is the Windows Firewall rule group Block IPs puts its rules in.
const FirewallGroup = "Zharp"

const (
	firewallRulePrefix = "Zharp-Block-"
	blocksSweepEvery   = time.Minute
)

// An address as ValidateBlockIPs leaves it: hex digits, dots, colons and a /prefix.
var firewallAddrRe = regexp.MustCompile(`^[0-9A-Fa-f.:]+(/[0-9]{1,3})?$`)

// FirewallRuleName is the rule that blocks one address.
func FirewallRuleName(ip string) string { return firewallRulePrefix + ip }

// firewallScript is the PowerShell that blocks (or unblocks) validated addresses: each one's rule
// is removed first, so blocking again replaces it rather than failing on the name.
func firewallScript(ips []string, remove bool) (string, error) {
	if len(ips) == 0 {
		return "", errors.New("no addresses")
	}
	quoted := make([]string, len(ips))
	for i, ip := range ips {
		if !firewallAddrRe.MatchString(ip) {
			return "", fmt.Errorf("%q is not an IP address or range", ip)
		}
		quoted[i] = "'" + ip + "'"
	}
	var b strings.Builder
	b.WriteString("$ErrorActionPreference = 'Stop'\n")
	b.WriteString("foreach ($ip in @(" + strings.Join(quoted, ",") + ")) {\n")
	b.WriteString("  Remove-NetFirewallRule -Name \"" + firewallRulePrefix + "$ip\" -ErrorAction SilentlyContinue\n")
	if !remove {
		b.WriteString("  New-NetFirewallRule -Name \"" + firewallRulePrefix + "$ip\" -DisplayName \"Zharp: block $ip\" -Group " + FirewallGroup +
			" -Direction Inbound -Action Block -RemoteAddress $ip -Description 'Blocked from Zharp (Block IPs). The Zharp agent removes it when the block ends.' | Out-Null\n")
	}
	b.WriteString("}\n")
	return b.String(), nil
}

// firewallArgv runs the script with Windows PowerShell: no profile, no prompts.
func firewallArgv(ips []string, remove bool) ([]string, error) {
	script, err := firewallScript(ips, remove)
	if err != nil {
		return nil, err
	}
	return []string{powershellPath(), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script}, nil
}

// blockEntry is one blocked address: until when (nil: until someone unblocks it).
type blockEntry struct {
	Until *time.Time `json:"until"`
}

// blockList is blocked-ips.json. run is held while rules are changed, so a block and the sweep
// don't remove each other's work.
type blockList struct {
	file string
	run  sync.Mutex

	mu        sync.Mutex
	lastSweep time.Time
	warned    bool
}

func newBlockList(file string) *blockList {
	if file == "" {
		return nil
	}
	return &blockList{file: file}
}

func (b *blockList) load() map[string]blockEntry {
	m := map[string]blockEntry{}
	if raw, err := os.ReadFile(b.file); err == nil {
		_ = json.Unmarshal(raw, &m)
	}
	return m
}

func (b *blockList) save(m map[string]blockEntry) error {
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(b.file), 0o750); err != nil {
		return err
	}
	tmp := b.file + ".new"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, b.file)
}

// record notes what a Block IPs or Unblock IPs run did: each address with its end (hours 0: none),
// or gone.
func (b *blockList) record(ips []string, remove bool, hours int, now time.Time) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	m := b.load()
	for _, ip := range ips {
		if remove {
			delete(m, ip)
			continue
		}
		e := blockEntry{}
		if hours > 0 {
			until := now.Add(time.Duration(hours) * time.Hour).UTC().Truncate(time.Second)
			e.Until = &until
		}
		m[ip] = e
	}
	return b.save(m)
}

// expired are the addresses whose block has ended, sorted.
func (b *blockList) expired(now time.Time) []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []string
	for ip, e := range b.load() {
		if e.Until != nil && !now.Before(*e.Until) {
			out = append(out, ip)
		}
	}
	sort.Strings(out)
	return out
}

// firewallLock holds Windows Firewall changes for a Block IPs or Unblock IPs run; nil for others.
func (a *actionRunner) firewallLock(def actionDef) *sync.Mutex {
	if a.blocks == nil || !def.Builtin || (def.ID != "block-ips" && def.ID != "unblock-ips") {
		return nil
	}
	a.blocks.run.Lock()
	return &a.blocks.run
}

// recordBlocks keeps a successful run's blocks (and their end) in blocked-ips.json.
func (a *actionRunner) recordBlocks(def actionDef, p actionParams) error {
	if a.blocks == nil || !def.Builtin || (def.ID != "block-ips" && def.ID != "unblock-ips") {
		return nil
	}
	return a.blocks.record(p.IPs, def.ID == "unblock-ips", p.BlockHours, a.now())
}

// expireBlocks removes the firewall rules of blocks that have ended: at the first call (the
// agent starting) and then once a minute. Whether actions are on doesn't matter: ending a block
// only ever opens what Zharp closed.
func (a *actionRunner) expireBlocks() {
	b := a.blocks
	if b == nil {
		return
	}
	if onMac {
		a.sweepMacBlocks()
		return
	}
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
	ips := b.expired(now)
	if len(ips) == 0 {
		return
	}
	argv, err := firewallArgv(ips, true)
	if err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		var out []byte
		out, _, err = a.exec(ctx, argv, true, 4096)
		cancel()
		if err != nil {
			err = fmt.Errorf("%v: %s", err, lastOutputLine(string(out)))
		}
	}
	if err == nil {
		err = b.record(ips, true, 0, now)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	switch {
	case err != nil && !b.warned:
		b.warned = true
		a.logger.Warn("actions: couldn't remove the firewall rules of blocks that ended; trying again every minute", zap.Strings("ips", ips), zap.Error(err))
	case err == nil:
		b.warned = false
		a.logger.Info("actions: blocks ended, firewall rules removed", zap.Strings("ips", ips))
	}
}
