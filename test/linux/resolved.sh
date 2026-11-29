#!/bin/bash
# Protected sites with systemd-resolved, on the machine itself (a CI runner).
# Protection stays off, so the machine keeps its Internet: only the test domain
# is blocked.
#
#   sudo bash test/linux/resolved.sh <anyvpn built for linux>
set -u
BIN=${1:?give the anyvpn binary}
FAILED=0
if [[ $EUID != 0 ]]; then echo "run as root"; exit 2; fi
systemctl is-active --quiet systemd-resolved || { echo "systemd-resolved is not running: skipped"; exit 0; }
resolvectl dns

say() { printf '\n== %s\n' "$*"; }
ok() { printf '   ok   %s\n' "$*"; }
bad() { printf '   FAIL %s\n' "$*"; FAILED=1; }
check() { if eval "$2" >/dev/null 2>&1; then ok "$1"; else bad "$1"; fi; }
until_ok() {
	local i
	for ((i = 0; i < $2 * 5; i++)); do
		if eval "$1" >/dev/null 2>&1; then return 0; fi
		sleep 0.2
	done
	return 1
}

cp "$BIN" /usr/local/bin/anyvpn && chmod 755 /usr/local/bin/anyvpn
cp /etc/hosts /tmp/hosts.before
mkdir -p /etc/anyvpn
printf 'update_check = false\n' >/etc/anyvpn/anyvpn.ini
NAME=deep.er.anyvpn-blocked.test
sunk() { resolvectl query "$NAME" 2>/dev/null | grep -q '127\.53\.'; }

say "block a site"
anyvpn daemon >/tmp/daemon.out 2>&1 &
DAEMON=$!
check "the service starts" "until_ok 'anyvpn status' 10"
anyvpn site add anyvpn-blocked.test
check "resolved is given the domain" "until_ok 'test -f /etc/systemd/resolved.conf.d/anyvpn.conf' 10"
check "a subdomain leads to this computer" 'until_ok sunk 20'
check "also through the C library" "until_ok 'getent ahostsv4 $NAME | grep -q 127.53.' 10"
check "other names resolve as before" "until_ok 'resolvectl query github.com' 20"

say "the program ends: the site stays blocked"
kill -TERM $DAEMON
wait $DAEMON 2>/dev/null
resolvectl flush-caches
check "no real address for a subdomain" '! resolvectl query '"$NAME"' 2>/dev/null | grep -Ev "127\.53\." | grep -Eq "([0-9]+\.){3}[0-9]+"'
check "other names still resolve" "until_ok 'resolvectl query github.com' 20"

say "uninstall"
anyvpn cleanup
check "the drop-in is gone" '! test -e /etc/systemd/resolved.conf.d/anyvpn.conf'
check "the hosts file is as before" 'diff /etc/hosts /tmp/hosts.before'
check "no rules are left" '! nft list ruleset | grep -q anyvpn'
check "names resolve" "until_ok 'resolvectl query github.com' 20"

if ((FAILED)); then
	say "log"
	tail -60 /var/log/anyvpn.log
	resolvectl status
	say "FAILED"
	exit 1
fi
say "ALL PASSED"
