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
(sleep 420; /sbin/pfctl -d) >/dev/null 2>&1 &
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
check "the rules are in the anchor" "pfctl -a com.apple/250.anyvpn -sr | grep -q 'block return out quick inet6 all'"

say "the address changes"
echo 151.101.1.140 >"$WORK/www/index.html"
reaches BLOCKED
refuse "the Internet is blocked" web
refuse "another user's program is blocked" other
refuse "ping is blocked" 'ping -c 1 -t 3 1.1.1.1'
GID=$(dscl . -read /Groups/_anyvpn PrimaryGroupID | awk '{print $2}')
group_connect() { python3 -c "import os,socket; os.setegid($GID); socket.create_connection(('1.1.1.1', 80), 5)"; }
check "the program's own group passes" group_connect

say "the accepted address returns"
echo 93.184.216.34 >"$WORK/www/index.html"
reaches PROTECTED 30
check "the Internet is open again" web

say "self test"
out=$("$AV" test)
check "anyvpn test passes: $(echo "$out" | head -1)" '[[ $out == PASSED* ]]'
reaches PROTECTED 30

say "the test message"
# a runner shows nothing to anyone: the command must answer, whatever the system says
out=$("$AV" notify 2>&1)
check "it answers: $out" '[[ $out == *"test message was sent"* || $out == *"could not be sent"* || $out == *"no one is signed in"* ]]'

say "the location services"
out=$("$AV" location 2>&1)
check "it answers: $out" '[[ $out == *"Location services are o"* || $out == *"cannot be told"* ]]'

say "the adapter lock"
out=$("$AV" adapter always)
check "the lock is on: $out" '[[ $out == *"ON: traffic may only use"* ]]'
reaches PROTECTED 30
check "the Internet is open through the locked adapter" web
check "another user's program passes the lock" other
check "the rules name the adapter" "pfctl -a com.apple/250.anyvpn -sr | grep -Eq '^pass out on [a-z]+[0-9]+ inet '"
refuse "and no longer pass every adapter" "pfctl -a com.apple/250.anyvpn -sr | grep -q '^pass out inet all'"
"$AV" adapter auto >/dev/null
reaches PROTECTED 30
check "the Internet is open without the lock" web
check "the rules pass every adapter again" "pfctl -a com.apple/250.anyvpn -sr | grep -q '^pass out inet all'"

say "another firewall is on"
# What the firewall of a VPN does with this system's packet filter: it replaces the
# main rules, blocks everything, and lets one adapter pass with states (for TCP pf
# keeps a state from the first packet only, so an answer that finds no state is
# dropped). Its rules come after those of the program. The adapter here is the one
# the Internet uses, in place of a tunnel. What the machine's own agent needs keeps passing.
IF=$(route -n get default | awk '/interface:/ {print $2}')
BLOCKED="curl -s -o /dev/null -m 5 --noproxy '*' http://1.0.0.1/"
{
	echo 'set skip on lo0'
	for k in scrub nat rdr dummynet; do echo "$k-anchor \"com.apple/*\""; done
	echo 'anchor "com.apple/*"'
	echo 'load anchor "com.apple" from "/etc/pf.anchors/com.apple"'
	[[ -n ${SUDO_USER:-} ]] && echo "pass out quick user $SUDO_USER flags any keep state"
	echo 'block all'
	echo 'block out quick inet proto tcp from any to 1.0.0.1'
	echo "pass out quick on $IF inet from any to any"
	echo "pass in quick on $IF inet from any to any"
} >"$WORK/other.conf"
other_on() { /sbin/pfctl -F all -f "$WORK/other.conf" 2>"$WORK/other.err"; }
other_off() { /sbin/pfctl -F all -f /etc/pf.conf >/dev/null 2>&1; }
if other_on; then
	ok "the other firewall's rules are loaded (interface $IF)"
else
	bad "the other firewall's rules did not load: $(cat "$WORK/other.err")"
fi
reaches PROTECTED 30
check "the Internet is open" web
check "another user's program passes" other
check "the program's own group is answered" group_connect
refuse "what the other firewall blocks stays blocked" "$BLOCKED"
echo 151.101.1.140 >"$WORK/www/index.html"
reaches BLOCKED
refuse "the Internet is blocked" web
refuse "another user's program is blocked" other
check "the program's own group is still answered" group_connect
echo 93.184.216.34 >"$WORK/www/index.html"
reaches PROTECTED 30
check "the Internet is open again" web
"$AV" adapter always >/dev/null
reaches PROTECTED 30
check "the Internet is open through the locked adapter" web
refuse "what the other firewall blocks stays blocked" "$BLOCKED"
"$AV" adapter auto >/dev/null
reaches PROTECTED 30
other_off
reaches PROTECTED 30
check "the Internet is open when the other firewall is off again" web
check "the rules of the program are still in place" "pfctl -a com.apple/250.anyvpn -sr | grep -q ."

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
