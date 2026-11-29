#!/bin/bash
# Builds the Linux packages of one architecture: .deb, .rpm and .tar.gz.
#
#   packaging/linux/build.sh <version> <amd64|arm64> <output folder>
#
# Needs Go, dpkg-deb, and rpmbuild for the .rpm (skipped if missing).
set -euo pipefail
VERSION=$1
ARCH=$2
OUT=$(mkdir -p "$3" && cd "$3" && pwd)
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
HERE=$ROOT/packaging/linux
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

(cd "$ROOT" && GOOS=linux GOARCH=$ARCH CGO_ENABLED=0 go build -trimpath \
	-ldflags "-s -w -X main.version=$VERSION" -o "$WORK/anyvpn" ./cmd/anyvpn-unix)

# --- the files as they are installed ---
files=$WORK/files
install -Dm755 "$WORK/anyvpn" "$files/usr/bin/anyvpn"
install -Dm644 "$HERE/anyvpn.service" "$files/usr/lib/systemd/system/anyvpn.service"
install -Dm644 "$HERE/anyvpn.desktop" "$files/usr/share/applications/anyvpn.desktop"
install -Dm644 "$HERE/anyvpn.png" "$files/usr/share/icons/hicolor/256x256/apps/anyvpn.png"
install -Dm644 "$ROOT/LICENSE" "$files/usr/share/doc/anyvpn-kill-switch/copyright"

# --- .deb ---
deb=$WORK/deb
cp -a "$files" "$deb"
mkdir -p "$deb/DEBIAN"
size=$(du -ks "$files" | cut -f1)
cat >"$deb/DEBIAN/control" <<EOF
Package: anyvpn-kill-switch
Version: $VERSION
Section: net
Priority: optional
Architecture: $ARCH
Installed-Size: $size
Depends: nftables, iproute2
Recommends: curl, libnotify-bin, pkexec | policykit-1, wireguard-tools
Maintainer: CloudTart <farshad-zamani@users.noreply.github.com>
Homepage: https://github.com/farshad-zamani/anyvpn-kill-switch
Description: VPN kill switch for any VPN or proxy
 Keeps the computer online only while its public IP address is one you
 accepted, and cuts the Internet the moment it changes.
EOF
install -m755 "$HERE/postinst" "$HERE/prerm" "$HERE/postrm" "$deb/DEBIAN/"
dpkg-deb --root-owner-group -Zxz --build "$deb" "$OUT/anyvpn-kill-switch_$ARCH.deb" >/dev/null

# --- .rpm ---
rpmarch=x86_64
[[ $ARCH == arm64 ]] && rpmarch=aarch64
if command -v rpmbuild >/dev/null; then
	rpmbuild -bb --quiet --target "$rpmarch-linux" \
		--define "_topdir $WORK/rpm" --define "_rpmdir $WORK/rpm/out" \
		--define "version $VERSION" --define "stage $files" \
		"$HERE/anyvpn.spec" >/dev/null
	cp "$WORK/rpm/out/$rpmarch/"*.rpm "$OUT/anyvpn-kill-switch.$rpmarch.rpm"
else
	echo "rpmbuild is missing: no .rpm"
fi

# --- .tar.gz for other distributions ---
name=anyvpn-kill-switch-$VERSION-linux-$ARCH
tar=$WORK/$name
mkdir -p "$tar"
install -m755 "$WORK/anyvpn" "$HERE/install.sh" "$HERE/uninstall.sh" "$tar/"
install -m644 "$HERE/anyvpn.service" "$HERE/anyvpn.desktop" "$HERE/anyvpn.png" "$ROOT/LICENSE" "$tar/"
# the file names carry no version, so that links to the latest release stay valid
tar -C "$WORK" --owner=0 --group=0 -czf "$OUT/anyvpn-kill-switch-linux-$ARCH.tar.gz" "$name"

ls -l "$OUT" | grep -E "$ARCH|$rpmarch"
