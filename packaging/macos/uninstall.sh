#!/bin/sh
# Removes AnyVPN Kill Switch and every rule and block. Settings stay in
# /etc/anyvpn unless --purge is given.
#
#   sudo /usr/local/share/anyvpn/uninstall.sh [--purge]
set -e
if [ "$(id -u)" != 0 ]; then
	echo "Run it with sudo."
	exit 1
fi
/bin/launchctl bootout system/com.cloudtart.anyvpn 2>/dev/null || true
if [ -x /usr/local/bin/anyvpn ]; then
	/usr/local/bin/anyvpn cleanup
fi
rm -f /usr/local/bin/anyvpn /Library/LaunchDaemons/com.cloudtart.anyvpn.plist
rm -rf "/Applications/AnyVPN Kill Switch.app"
if [ "${1:-}" = --purge ]; then
	rm -rf /etc/anyvpn /var/db/anyvpn /var/run/anyvpn
	rm -f /var/log/anyvpn.log /var/log/anyvpn.log.old /var/log/anyvpn-service.log
	/usr/sbin/dseditgroup -q -o delete _anyvpn 2>/dev/null || true
fi
/usr/sbin/pkgutil --forget com.cloudtart.anyvpn >/dev/null 2>&1 || true
rm -rf /usr/local/share/anyvpn
echo "AnyVPN Kill Switch is removed."
