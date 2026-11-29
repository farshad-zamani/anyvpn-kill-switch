#!/bin/sh
# Installs AnyVPN Kill Switch from the .tar.gz, for distributions without .deb or
# .rpm. Run it again from a newer archive to update; settings are kept.
set -e
here=$(cd "$(dirname "$0")" && pwd)
if [ "$(id -u)" != 0 ]; then
	echo "Run it as root:  sudo ./install.sh"
	exit 1
fi
for tool in nft ip systemctl; do
	if ! command -v "$tool" >/dev/null 2>&1; then
		echo "The command '$tool' is missing. AnyVPN Kill Switch needs nftables, iproute2 and systemd."
		exit 1
	fi
done

install -Dm755 "$here/anyvpn" /usr/local/bin/anyvpn
sed 's#/usr/bin/anyvpn#/usr/local/bin/anyvpn#' "$here/anyvpn.service" >/etc/systemd/system/anyvpn.service
install -Dm644 "$here/anyvpn.desktop" /usr/local/share/applications/anyvpn.desktop
install -Dm644 "$here/anyvpn.png" /usr/local/share/icons/hicolor/256x256/apps/anyvpn.png
systemctl daemon-reload
systemctl enable anyvpn.service
systemctl restart anyvpn.service
echo "AnyVPN Kill Switch is installed. Open its window with:  anyvpn ui   (commands: anyvpn help)"
