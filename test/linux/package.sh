#!/bin/bash
# Installs the .deb on a disposable machine with systemd (a CI runner) and uses
# it for real: real address services, real name lookups, the real service. The
# Internet of the machine is closed for short moments.
#
#   sudo bash test/linux/package.sh <anyvpn.deb>
set -u
DEB=$(readlink -f "${1:?give the .deb}")
FAILED=0
if [[ $EUID != 0 ]]; then echo "run as root"; exit 2; fi
# whatever happens, the machine gets its network back
(sleep 300; nft delete table inet anyvpn; nft delete table inet anyvpn_sites) >/dev/null 2>&1 &
SAFETY=$!

say() { printf '\n== %s\n' "$*"; }
ok() { printf '   ok   %s\n' "$*"; }
bad() { printf '   FAIL %s\n' "$*"; FAILED=1; }
check() { if eval "$2" >/dev/null 2>&1; then ok "$1"; else bad "$1"; fi; }
refuse() { if eval "$2" >/dev/null 2>&1; then bad "$1"; else ok "$1"; fi; }
until_ok() {
	local i
	for ((i = 0; i < $2 * 2; i++)); do
		if eval "$1" >/dev/null 2>&1; then return 0; fi
		sleep 0.5
	done
	return 1
}
state() { anyvpn status 2>/dev/null | sed -n 's/^State    : //p'; }
reaches() { if until_ok "[[ \$(state) == $1* ]]" "${2:-45}"; then ok "state $1"; else bad "state $1 (is: $(state))"; anyvpn status; fi; }
web() { curl -s -o /dev/null -m 6 https://example.com/; }

say "install"
check "the package installs" "apt-get install -y '$DEB'"
check "the service runs" 'systemctl is-active anyvpn'
check "and starts with the system" 'systemctl is-enabled anyvpn'
check "status says off" '[[ $(state) == OFF ]]'
check "the Internet is open" web
anyvpn follow network # cloud machines may use several addresses of one provider

say "protect"
anyvpn on
reaches PROTECTED
check "the Internet is open" web
anyvpn status
out=$(anyvpn test)
check "anyvpn test passes: $(echo "$out" | head -1)" '[[ $out == PASSED* ]]'
reaches PROTECTED

say "restart of the service"
check "restarts" 'systemctl restart anyvpn'
reaches PROTECTED
check "open again on the same address" web

say "block"
anyvpn block
refuse "the Internet is blocked" web
anyvpn approve -y
reaches PROTECTED

say "an update over a protected machine"
check "reinstalls" "apt-get install -y --reinstall '$DEB'"
reaches PROTECTED
check "open" web

say "stopping the service keeps the machine closed"
systemctl stop anyvpn
refuse "closed" web
systemctl start anyvpn
reaches PROTECTED

say "remove"
check "the package is removed" 'apt-get remove -y anyvpn-kill-switch'
check "no rules are left" '! nft list ruleset | grep -q anyvpn'
check "the Internet is open" web
apt-get purge -y anyvpn-kill-switch >/dev/null 2>&1
check "purge removes the settings" '! test -e /etc/anyvpn'

kill $SAFETY 2>/dev/null
if ((FAILED)); then
	say "log"
	tail -80 /var/log/anyvpn.log
	journalctl -u anyvpn --no-pager | tail -30
	say "FAILED"
	exit 1
fi
say "ALL PASSED"
