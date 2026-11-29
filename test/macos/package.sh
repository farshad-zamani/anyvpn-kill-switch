#!/bin/bash
# Installs the .pkg on a disposable Mac (a CI runner) and uses it for real: real
# address services, real name lookups, launchd. The Internet of the machine is
# closed for short moments.
#
#   sudo bash test/macos/package.sh <anyvpn.pkg>
set -u
PKG=${1:?give the .pkg}
FAILED=0
if [[ $EUID != 0 ]]; then echo "run as root"; exit 2; fi
# whatever happens, the machine gets its network back
(sleep 300; /sbin/pfctl -d) >/dev/null 2>&1 &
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
AV=/usr/local/bin/anyvpn
state() { "$AV" status 2>/dev/null | sed -n 's/^State    : //p'; }
reaches() { if until_ok "[[ \$(state) == $1* ]]" "${2:-45}"; then ok "state $1"; else bad "state $1 (is: $(state))"; "$AV" status; fi; }
web() { curl -s -o /dev/null -m 6 https://example.com/; }

say "install"
check "the package installs" "installer -pkg '$PKG' -target /"
check "the service is loaded" 'launchctl print system/com.cloudtart.anyvpn'
check "and answers" "until_ok '$AV status' 20"
check "status says off" '[[ $(state) == OFF ]]'
check "the application icon is there" 'test -x "/Applications/AnyVPN Kill Switch.app/Contents/MacOS/open-window"'
check "the Internet is open" web
"$AV" follow network # cloud machines may use several addresses of one provider

say "protect"
"$AV" on
reaches PROTECTED
check "the Internet is open" web
"$AV" status
out=$("$AV" test)
check "anyvpn test passes: $(echo "$out" | head -1)" '[[ $out == PASSED* ]]'
reaches PROTECTED

say "the program dies and the system starts it again"
pkill -9 -f 'anyvpn daemon'
check "it is started again" "until_ok '$AV status' 30"
reaches PROTECTED
check "open on the same address" web

say "block"
"$AV" block
refuse "the Internet is blocked" web
"$AV" approve -y
reaches PROTECTED

say "an update over a protected machine"
check "installs again" "installer -pkg '$PKG' -target /"
check "answers" "until_ok '$AV status' 20"
reaches PROTECTED
check "open" web

say "remove"
check "the uninstaller runs" '/usr/local/share/anyvpn/uninstall.sh --purge'
check "the program is gone" '! test -e /usr/local/bin/anyvpn'
check "no process is left" '! pgrep -f "/usr/local/bin/anyvpn"'
check "the anchor is empty" '[[ -z $(pfctl -a com.apple/250.anyvpn -sr 2>/dev/null) ]]'
check "the Internet is open" web

kill $SAFETY 2>/dev/null
if ((FAILED)); then
	say "log"
	tail -80 /var/log/anyvpn.log
	tail -30 /var/log/anyvpn-service.log
	pfctl -a com.apple/250.anyvpn -sr
	/sbin/pfctl -a com.apple/250.anyvpn -F rules
	say "FAILED"
	exit 1
fi
say "ALL PASSED"
