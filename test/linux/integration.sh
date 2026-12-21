#!/bin/bash
# End-to-end test of AnyVPN Kill Switch on a real Linux kernel. It runs inside a
# disposable privileged container (see run.sh): the program protects the
# container's own network, whose only way out leads to a network namespace that
# plays the Internet.
set -u
BIN=${1:-/usr/local/bin/anyvpn}
HERE=$(dirname "$(readlink -f "$0")")
FAILED=0

say() { printf '\n== %s\n' "$*"; }
ok() { printf '   ok   %s\n' "$*"; }
bad() { printf '   FAIL %s\n' "$*"; FAILED=1; }
check() { if eval "$2" >/dev/null 2>&1; then ok "$1"; else bad "$1"; fi; }
refuse() { if eval "$2" >/dev/null 2>&1; then bad "$1"; else ok "$1"; fi; }

# waits up to $2 seconds for the command $1 to succeed
until_ok() {
	local i
	for ((i = 0; i < $2 * 5; i++)); do
		if eval "$1" >/dev/null 2>&1; then return 0; fi
		sleep 0.2
	done
	return 1
}
state() { anyvpn status 2>/dev/null | sed -n 's/^State    : //p'; }
reaches() { if until_ok "[[ \$(state) == $1* ]]" "${2:-20}"; then ok "state $1"; else bad "state $1 (is: $(state))"; fi; }
web() { curl -s -m 3 --noproxy '*' http://10.200.0.1:8080/ | grep -q ok; }

say "set up a computer and an Internet"
ip netns add inet
ip link add veth0 type veth peer name veth1
ip link set veth1 netns inet
ip addr add 10.200.0.2/24 dev veth0
ip link set veth0 up
ip netns exec inet ip addr add 10.200.0.1/24 dev veth1
ip netns exec inet ip link set veth1 up
ip netns exec inet ip link set lo up
ip route replace default via 10.200.0.1 dev veth0
echo 93.184.216.34 >/tmp/ip
echo 151.101.1.140 >/tmp/vpn-ip
ip netns exec inet python3 "$HERE/fake-internet.py" &
cp "$BIN" /usr/local/bin/anyvpn && chmod 755 /usr/local/bin/anyvpn
cp /etc/hosts /tmp/hosts.before
echo "nameserver 10.200.0.1" >/etc/resolv.conf
mkdir -p /etc/anyvpn
cat >/etc/anyvpn/anyvpn.ini <<'EOF'
interval = 1
max_unverified = 3
max_unverified_tunnel = 15
tripwire = false
udp_check = false
update_check = false
service4 = http://10.200.0.1/
service6 = http://[fd00::1]:9/
EOF
check "the fake Internet answers" 'until_ok web 10'

start_daemon() {
	anyvpn daemon >>/tmp/daemon.out 2>&1 &
	DAEMON=$!
	until_ok 'anyvpn status' 10 || bad "the service did not start: $(tail -5 /tmp/daemon.out)"
}

say "start: protection off"
start_daemon
check "status says off" '[[ $(state) == OFF ]]'
check "the Internet is open" web
check "no rules" '! nft list table inet anyvpn'
check "the control socket is for root only" '[[ $(stat -c %a /run/anyvpn/control.sock) == 600 ]]'

say "protection on"
anyvpn on
reaches PROTECTED
check "the Internet is open" web
check "the opening expires by itself" "nft list set inet anyvpn gate | grep -q 'timeout'"
check "another user's program passes while open" 'setpriv --reuid=65534 --regid=65534 --clear-groups curl -s -m 3 http://10.200.0.1:8080/'

say "the address changes"
curl -s -N -m 60 http://10.200.0.1:8080/stream -o /tmp/stream &
STREAM=$!
sleep 1
echo 151.101.1.140 >/tmp/ip
reaches BLOCKED
refuse "new connections are refused" web
before=$(date +%s%N)
curl -s -m 5 http://10.200.0.1:8080/ >/dev/null 2>&1
took=$((($(date +%s%N) - before) / 1000000))
check "and fail at once (${took} ms)" "((took < 1500))"
refuse "another user's program is blocked" 'setpriv --reuid=65534 --regid=65534 --clear-groups curl -s -m 3 http://10.200.0.1:8080/'
refuse "ping is blocked" 'ping -c 1 -W 2 10.200.0.1'
size=$(stat -c %s /tmp/stream)
sleep 2
check "the open connection carries nothing" "[[ \$(stat -c %s /tmp/stream) == $size ]]"
# ending it needs a kernel built with INET_DIAG_DESTROY (distributions have it;
# the kernel of Docker Desktop does not)
if zcat /proc/config.gz 2>/dev/null | grep -q '# CONFIG_INET_DIAG_DESTROY is not set'; then
	printf '   --   this kernel cannot end connections of other programs
'
else
	check "and was ended" "until_ok '! kill -0 $STREAM' 5"
fi
kill $STREAM 2>/dev/null
refuse "no complaint about ending connections" "grep -q 'ending connections' /var/log/anyvpn.log"

say "the accepted address returns"
echo 93.184.216.34 >/tmp/ip
reaches PROTECTED 30
check "the Internet is open again" web

say "self test"
out=$(anyvpn test)
check "anyvpn test passes: $(echo "$out" | head -1)" '[[ $out == PASSED* ]]'
reaches PROTECTED 30

say "the test message"
out=$(anyvpn notify)
check "it answers; nobody sits at a desktop here: $out" '[[ $out == *"no one is signed in"* || $out == *"notify-send is not installed"* ]]'

say "the location services"
# no GeoClue in the container: nothing is claimed
out=$(anyvpn location)
check "it answers: $out" '[[ $out == *"cannot be told"* || $out == *"Location services are o"* ]]'

say "the program is killed"
kill -9 $DAEMON
wait $DAEMON 2>/dev/null
if until_ok '! web' 9; then ok "the Internet closed by itself"; else bad "the Internet stayed open after the program died"; fi
start_daemon
check "the next start resumes" '[[ $(state) != OFF ]]'
reaches PROTECTED 30
check "open on the accepted address" web

say "the program is stopped by the system"
kill -TERM $DAEMON
wait $DAEMON 2>/dev/null
refuse "the Internet stays closed" web
check "the rules stay" 'nft list table inet anyvpn'
echo 151.101.1.140 >/tmp/ip
start_daemon
reaches BLOCKED
refuse "a new address stays blocked after a restart" web

say "approving"
printf 'y\n' | anyvpn approve
reaches PROTECTED
check "open on the approved address" web
anyvpn block
refuse "block now blocks" web

say "VPN servers stay reachable while blocked"
anyvpn vpn add 10.200.0.1
check "the server is reachable" web
anyvpn vpn remove 10.200.0.1
refuse "and not after removing it" web

say "protection off"
anyvpn off
check "the Internet is open" web
check "no rules" '! nft list table inet anyvpn'
check "status says off" '[[ $(state) == OFF ]]'

say "protected sites"
anyvpn site add https://www.blocked.test/page
check "the hosts file lists it" "until_ok 'grep -q www.blocked.test /etc/hosts' 5"
check "the name leads to this computer" "until_ok 'getent ahostsv4 blocked.test | grep -q 127.53.' 5"
check "also a subdomain that is not listed" "until_ok 'getent ahostsv4 deep.er.blocked.test | grep -q 127.53.' 10"
check "other names still resolve" 'getent ahostsv4 elsewhere.test | grep -q 10.200.0.1'
check "a visit shows why" "curl -s -m 5 --noproxy '*' http://blocked.test/ | grep -q 'This site is protected'"
echo 93.184.216.34 >/tmp/ip # not the address approved last
anyvpn on
reaches BLOCKED
refuse "a new address is not taken on its own when protection is turned on" web
echo 151.101.1.140 >/tmp/ip # the approved one
reaches PROTECTED
check "open while protected" "until_ok 'getent ahostsv4 deep.er.blocked.test | grep -q 10.200.0.1' 10"
check "the hosts file is clean while open" "until_ok '! grep -q blocked.test /etc/hosts' 5"
sleep 1
anyvpn off
check "blocked again when off" "until_ok 'getent ahostsv4 deep.er.blocked.test | grep -q 127.53.' 10"

say "the window"
url=$(anyvpn ui-url)
code=${url##*code=}
port=$(sed -E 's#.*127.0.0.1:([0-9]+)/.*#\1#' <<<"$url")
login() { curl -s -m 5 -H 'Content-Type: application/json' -d "{\"code\":\"$code\"}" "http://127.0.0.1:$port/api/login"; }
token=$(login | sed -E 's/.*"token":"([0-9a-f]+)".*/\1/')
check "the link opens it" '[[ ${#token} -ge 32 ]]'
check "only once" '! login | grep -q token'
api() { curl -s -m 5 -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' "$@" -d '{"cmd":"ping"}' "http://127.0.0.1:$port/api/command"; }
check "commands need the token" '[[ $(api) == 401 ]]'
check "commands work with it" '[[ $(api -H "Authorization: Bearer $token") == 200 ]]'
check "a foreign Host name is refused" '[[ $(api -H "Authorization: Bearer $token" -H "Host: attacker.example") == 403 ]]'
check "the page is served" "curl -s -m 5 http://127.0.0.1:$port/ | grep -q 'AnyVPN Kill Switch'"

say "a VPN tunnel on this computer (WireGuard)"
FAR=198.51.100.1 # a server on the Internet, reached through whatever is the default
ip netns exec inet ip addr add $FAR/32 dev lo
if command -v wg >/dev/null && ip link add wg-test type wireguard 2>/dev/null; then
	ip link del wg-test
	# where WireGuard keeps keys: some hosts confine "wg" to this folder
	KEYS=/etc/wireguard
	mkdir -p $KEYS
	(umask 077 && wg genkey >$KEYS/server.key && wg genkey >$KEYS/client.key)
	ip netns exec inet ip link add wg-srv type wireguard
	ip netns exec inet wg set wg-srv listen-port 51820 private-key $KEYS/server.key \
		peer "$(wg pubkey <$KEYS/client.key)" allowed-ips 10.8.0.2/32
	ip netns exec inet ip addr add 10.8.0.1/24 dev wg-srv
	ip netns exec inet ip link set wg-srv up
	# as wg-quick does: everything through the tunnel, except its own packets
	vpn_up() {
		ip link add wg0 type wireguard
		wg set wg0 private-key $KEYS/client.key fwmark 51820 peer "$(wg pubkey <$KEYS/server.key)" \
			endpoint 10.200.0.1:51820 allowed-ips 0.0.0.0/0 persistent-keepalive 1
		ip addr add 10.8.0.2/24 dev wg0
		ip link set wg0 up
		ip route add default dev wg0 table 51820
		ip rule add not fwmark 51820 table 51820
		ip rule add table main suppress_prefixlength 0
	}
	vpn_down() {
		ip rule del not fwmark 51820 table 51820
		ip rule del table main suppress_prefixlength 0
		ip link del wg0
	}
	far() { curl -s -m 3 --noproxy '*' http://$FAR:8080/ | grep -q ok; }
	sed -i "s#^service4 = .*#service4 = http://$FAR/#" /etc/anyvpn/anyvpn.ini
	echo 93.184.216.34 >/tmp/ip      # the address without the VPN
	echo 151.101.1.140 >/tmp/vpn-ip # the address of the VPN
	kill -TERM $DAEMON
	wait $DAEMON 2>/dev/null
	anyvpn off >/dev/null
	# forget everything, as on a computer that has never been protected
	rm -f /var/lib/anyvpn/state.json /var/lib/anyvpn/history.json /var/lib/anyvpn/found.json
	start_daemon
	vpn_up
	check "the tunnel works" "until_ok far 10"
	anyvpn on
	reaches PROTECTED
	check "the address of the VPN is accepted" 'anyvpn status | grep -q "151.101.1.140"'
	check "its server was found" "anyvpn status | grep 'reachable while blocked' | grep -q 10.200.0.1"
	check "traffic is locked to the tunnel" "anyvpn status | grep -q 'lock ON: traffic may only use wg0'"
	check "the Internet is open through the VPN" far

	# a VPN that keeps one network outside its tunnel, as "everything but one
	# country" does: the lock must not close that network
	DIRECT=203.0.113.9
	ip netns exec inet ip addr add $DIRECT/32 dev lo
	direct() { curl -s -m 3 --noproxy '*' http://$DIRECT:8080/ | grep -q ok; }
	ip route add 203.0.113.0/24 via 10.200.0.1 dev veth0
	check "a network the VPN routes around its tunnel opens although the lock is on" "until_ok direct 25"
	check "the lock is still on, and says so" "anyvpn status | grep -q 'lock ON: traffic may only use wg0 (and 1 networks'"
	check "everything else still goes through the tunnel" far

	vpn_down
	refuse "nothing leaves outside the tunnel, from the first moment" far
	reaches BLOCKED
	refuse "still blocked" far
	refuse "the network outside the tunnel is closed too while blocked" direct

	vpn_up
	reaches PROTECTED 40
	check "the VPN reconnected while blocked, and the Internet opened by itself" far
	check "the network outside the tunnel opens again" "until_ok direct 25"
	kill -9 $DAEMON
	wait $DAEMON 2>/dev/null
	check "it closes by itself with everything else when the program dies" "until_ok '! direct' 12"
	start_daemon
	reaches PROTECTED 40
	check "and opens again with the program" "until_ok direct 25"

	ip netns exec inet ip link set wg-srv down # the VPN server stops answering
	check "no way around a dead tunnel" "until_ok '! far' 10"
	sleep 4 # past max_unverified, within max_unverified_tunnel
	check "a silent tunnel is not closed at once" '[[ $(state) == PROTECTED* ]]'
	reaches PAUSED 20
	ip netns exec inet ip link set wg-srv up
	reaches PROTECTED 40
	check "open again" far
	anyvpn off
	ip route del 203.0.113.0/24
	vpn_down
	sed -i "s#^service4 = .*#service4 = http://10.200.0.1/#" /etc/anyvpn/anyvpn.ini
	kill -TERM $DAEMON
	wait $DAEMON 2>/dev/null
	start_daemon
else
	printf '   --   WireGuard is not available on this kernel\n'
fi

say "uninstall"
echo 151.101.1.140 >/tmp/ip # the address approved last, with or without the VPN test
anyvpn on
reaches PROTECTED
refuse "cleanup is refused while the service runs" 'anyvpn cleanup'
check "and removed nothing" 'nft list table inet anyvpn'
# at once, as uninstallers do: cleanup has to wait for the service to end
kill -TERM $DAEMON
anyvpn cleanup
wait $DAEMON 2>/dev/null
check "no rules of any kind" '! nft list ruleset | grep -q anyvpn'
check "the hosts file is as before" 'diff /etc/hosts /tmp/hosts.before'
check "the Internet is open" web

if ((FAILED)); then
	say "log"
	tail -80 /var/log/anyvpn.log
	say "rules"
	nft list ruleset
	say "FAILED"
	exit 1
fi
say "ALL PASSED"
