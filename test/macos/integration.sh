#!/bin/bash
# End-to-end test of AnyVPN Kill Switch on macOS with the real packet filter.
# Run as root on a disposable machine (a CI runner): it closes the machine's
# Internet for short moments. The address check service is local and answers what
# the test tells it; "the Internet" is a real address on the Internet.
#
#   sudo bash test/macos/integration.sh <anyvpn built for macOS>
set -u
BIN=${1:?give the anyvpn binary}
FAILED=0
SITE=http://1.1.1.1/ # by address, so that no name lookup is involved

if [[ $EUID != 0 ]]; then echo "run as root"; exit 2; fi

# whatever happens, the machine gets its network back
(sleep 240; /sbin/pfctl -d) >/dev/null 2>&1 &
SAFETY=$!

say() { printf '\n== %s\n' "$*"; }
ok() { printf '   ok   %s\n' "$*"; }
bad() { printf '   FAIL %s\n' "$*"; FAILED=1; }
check() { if eval "$2" >/dev/null 2>&1; then ok "$1"; else bad "$1"; fi; }
refuse() { if eval "$2" >/dev/null 2>&1; then bad "$1"; else ok "$1"; fi; }
until_ok() {
	local i
	for ((i = 0; i < $2 * 5; i++)); do
		if eval "$1" >/dev/null 2>&1; then return 0; fi
		sleep 0.2
	done
	return 1
}
state() { "$AV" status 2>/dev/null | sed -n 's/^State    : //p'; }
reaches() { if until_ok "[[ \$(state) == $1* ]]" "${2:-20}"; then ok "state $1"; else bad "state $1 (is: $(state))"; fi; }
web() { curl -s -o /dev/null -m 5 --noproxy '*' "$SITE"; }
# a request by a user who is not the program
other() { sudo -u nobody curl -s -o /dev/null -m 5 --noproxy '*' "$SITE"; }

WORK=$(mktemp -d)
AV=/usr/local/bin/anyvpn
mkdir -p /usr/local/bin /etc/anyvpn "$WORK/www"
cp "$BIN" "$AV" && chmod 755 "$AV"
cp /etc/hosts "$WORK/hosts.before"
echo 93.184.216.34 >"$WORK/www/index.html"
(cd "$WORK/www" && exec python3 -m http.server 8765 --bind 127.0.0.1) >/dev/null 2>&1 &
SERVICE=$!
cat >/etc/anyvpn/anyvpn.ini <<'EOF'
interval = 1
max_unverified = 3
tripwire = false
udp_check = false
update_check = false
service4 = http://127.0.0.1:8765/
service6 = http://[::1]:9/
EOF

start_daemon() {
	"$AV" daemon >>"$WORK/daemon.out" 2>&1 &
	DAEMON=$!
	until_ok "$AV status" 20 || bad "the service did not start: $(tail -5 "$WORK/daemon.out")"
}

say "start: protection off"
check "the Internet is reachable on this machine" web
start_daemon
check "status says off" '[[ $(state) == OFF ]]'
check "the group of the program exists" 'dscl . -read /Groups/_anyvpn PrimaryGroupID'
check "the control socket is for root only" '[[ $(stat -f %Lp /var/run/anyvpn/control.sock) == 600 ]]'

say "protection on"
"$AV" on
reaches PROTECTED
check "the Internet is open" web
check "another user's program passes while open" other
check "the rules are in the anchor" "pfctl -a com.apple/250.anyvpn -sr | grep -q 'block return out quick all'"

say "the address changes"
echo 151.101.1.140 >"$WORK/www/index.html"
reaches BLOCKED
refuse "the Internet is blocked" web
refuse "another user's program is blocked" other
refuse "ping is blocked" 'ping -c 1 -t 3 1.1.1.1'
GID=$(dscl . -read /Groups/_anyvpn PrimaryGroupID | awk '{print $2}')
check "the program's own group passes" "python3 -c 'import os,socket; os.setegid($GID); socket.create_connection((\"1.1.1.1\", 80), 5)'"

say "the accepted address returns"
echo 93.184.216.34 >"$WORK/www/index.html"
reaches PROTECTED 30
check "the Internet is open again" web

say "self test"
out=$("$AV" test)
check "anyvpn test passes: $(echo "$out" | head -1)" '[[ $out == PASSED* ]]'
reaches PROTECTED 30

say "the adapter lock"
out=$("$AV" adapter always)
check "the lock is on: $out" '[[ $out == *"ON: traffic may only use"* ]]'
reaches PROTECTED 30
check "the Internet is open through the locked adapter" web
check "another user's program passes the lock" other
check "the rules name the adapter" "pfctl -a com.apple/250.anyvpn -sr | grep -Eq '^pass out quick on [a-z]+[0-9]+ inet '"
refuse "and no longer pass every adapter" "pfctl -a com.apple/250.anyvpn -sr | grep -q '^pass out quick inet all'"
"$AV" adapter auto >/dev/null
reaches PROTECTED 30
check "the Internet is open without the lock" web
check "the rules pass every adapter again" "pfctl -a com.apple/250.anyvpn -sr | grep -q '^pass out quick inet all'"

say "the program is killed"
kill -9 $DAEMON
wait $DAEMON 2>/dev/null
if until_ok '! web' 12; then ok "the second process closed the Internet"; else bad "the Internet stayed open after the program died"; fi
start_daemon
reaches PROTECTED 30
check "open again on the accepted address" web

say "the program is stopped by the system"
kill -TERM $DAEMON
wait $DAEMON 2>/dev/null
refuse "the Internet stays closed" web
check "no second process is left" '! pgrep -f "anyvpn watchdog"'

say "uninstall"
"$AV" cleanup
check "the Internet is open" web
check "the anchor is empty" '[[ -z $(pfctl -a com.apple/250.anyvpn -sr 2>/dev/null) ]]'

say "protected sites"
start_daemon
check "status says off" '[[ $(state) == OFF ]]'
"$AV" site add anyvpn-blocked.test
lookup() { dscacheutil -q host -a name "$1" | grep -q '127\.53\.'; }
check "the hosts file lists it" "until_ok 'grep -q www.anyvpn-blocked.test /etc/hosts' 5"
check "a file in /etc/resolver covers it" "until_ok 'test -f /etc/resolver/anyvpn-blocked.test' 5"
check "also a subdomain that is not listed" "until_ok 'lookup deep.er.anyvpn-blocked.test' 15"
check "a visit shows why" "curl -s -m 5 --noproxy '*' http://anyvpn-blocked.test/ | grep -q 'This site is protected'"
"$AV" site remove anyvpn-blocked.test
check "removed again" "until_ok '! test -f /etc/resolver/anyvpn-blocked.test && ! grep -q anyvpn-blocked /etc/hosts' 10"
kill -TERM $DAEMON
wait $DAEMON 2>/dev/null
"$AV" cleanup
check "the hosts file is as before" "diff /etc/hosts $WORK/hosts.before"
check "the Internet is open" web

kill $SERVICE $SAFETY 2>/dev/null
if ((FAILED)); then
	say "log"
	tail -80 /var/log/anyvpn.log
	tail -20 "$WORK/daemon.out"
	say "rules"
	pfctl -sr
	pfctl -a com.apple/250.anyvpn -sr
	pfctl -s info
	say "FAILED"
	/sbin/pfctl -a com.apple/250.anyvpn -F rules
	exit 1
fi
say "ALL PASSED"
