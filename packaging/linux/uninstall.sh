#!/bin/sh
# Removes what install.sh installed, and every rule and block. Settings stay in
# /etc/anyvpn unless --purge is given.
set -e
if [ "$(id -u)" != 0 ]; then
	echo "Run it as root:  sudo ./uninstall.sh"
	exit 1
fi
systemctl disable --now anyvpn.service 2>/dev/null || true
if [ -x /usr/local/bin/anyvpn ]; then
	/usr/local/bin/anyvpn cleanup
fi
rm -f /usr/local/bin/anyvpn /etc/systemd/system/anyvpn.service \
	/usr/local/share/applications/anyvpn.desktop /usr/local/share/icons/hicolor/256x256/apps/anyvpn.png
systemctl daemon-reload
if [ "${1:-}" = --purge ]; then
	rm -rf /etc/anyvpn /var/lib/anyvpn /run/anyvpn
	rm -f /var/log/anyvpn.log /var/log/anyvpn.log.old
fi
echo "AnyVPN Kill Switch is removed."
