#!/usr/bin/env bash
# Server actions on macOS, for real, on a GitHub macOS runner (passwordless sudo): the agent's
# `actions enable` (files, the zharp-actions account), then the end-to-end test as root
# (zharpexporter/actions_mac_e2e_test.go): a dummy LaunchDaemon restarted, stopped and started;
# 203.0.113.7 blocked and unblocked in pf; custom actions as zharp-actions and root, and one that
# times out. Then `actions disable`. Run from the repository root with ./zharp-collector and
# ./e2e.test built for this Mac.
set -euxo pipefail

BIN="$(pwd)/zharp-collector"
sw_vers
sudo /sbin/pfctl -s info | head -3 || true
sudo /sbin/pfctl -s rules || true
grep -n anchor /etc/pf.conf || true

pfconf="$(shasum /etc/pf.conf)"

# The service isn't installed here: enable's restart only warns.
sudo "$BIN" actions enable

# Root's files, writable by nobody else.
for f in /etc/zharp/actions.enabled /etc/zharp/actions.yaml /etc/zharp/block.pf; do
  test "$(stat -f '%Su:%Sg %Lp' "$f")" = "root:wheel 644"
done
test "$(stat -f '%Su %Lp' /var/lib/zharp-collector)" = "root 700"
sudo test -s /var/lib/zharp-collector/actions-key
grep -q 'table <zharp_block> persist' /etc/zharp/block.pf
# pf.conf is not touched.
test "$(shasum /etc/pf.conf)" = "$pfconf"

# The hidden account custom actions run as by default.
id zharp-actions
uid="$(id -u zharp-actions)"
test "$uid" -ge 400 && test "$uid" -lt 500
dscl . -read /Users/zharp-actions UserShell | grep -q '/usr/bin/false'
dscl . -read /Users/zharp-actions NFSHomeDirectory | grep -q '/var/empty'
dscl . -read /Users/zharp-actions IsHidden | grep -q 1
# Enabling again keeps everything (and doesn't make a second account).
sudo "$BIN" actions enable
test "$(id -u zharp-actions)" = "$uid"

sudo "$BIN" actions status

sudo ./e2e.test -test.run TestMacActionsE2E -test.v -test.count=1

test "$(shasum /etc/pf.conf)" = "$pfconf"

sudo "$BIN" actions disable
test ! -e /etc/zharp/actions.enabled
sudo /sbin/pfctl -s info | head -1
