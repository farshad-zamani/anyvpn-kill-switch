#!/bin/bash
# Builds the macOS installer package (universal: Apple silicon and Intel). Runs
# on macOS.
#
#   packaging/macos/build.sh <version> <output folder>
#
# The package is not signed with an Apple developer certificate, so macOS asks the
# user to confirm before installing it.
set -euo pipefail
VERSION=$1
OUT=$(mkdir -p "$2" && cd "$2" && pwd)
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
HERE=$ROOT/packaging/macos
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

for arch in amd64 arm64; do
	(cd "$ROOT" && GOOS=darwin GOARCH=$arch CGO_ENABLED=0 go build -trimpath \
		-ldflags "-s -w -X main.version=$VERSION" -o "$WORK/anyvpn-$arch" ./cmd/anyvpn-unix)
done
lipo -create -output "$WORK/anyvpn" "$WORK/anyvpn-amd64" "$WORK/anyvpn-arm64"
codesign --force --sign - "$WORK/anyvpn" # ad hoc: required on Apple silicon

files=$WORK/files
mkdir -p "$files/usr/local/bin" "$files/usr/local/share/anyvpn" "$files/Library/LaunchDaemons"
install -m755 "$WORK/anyvpn" "$files/usr/local/bin/anyvpn"
install -m755 "$HERE/uninstall.sh" "$files/usr/local/share/anyvpn/uninstall.sh"
install -m644 "$ROOT/LICENSE" "$files/usr/local/share/anyvpn/LICENSE"
install -m644 "$HERE/com.cloudtart.anyvpn.plist" "$files/Library/LaunchDaemons/"

# an application icon that opens the window
app="$files/Applications/AnyVPN Kill Switch.app/Contents"
mkdir -p "$app/MacOS" "$app/Resources"
sed "s/@VERSION@/$VERSION/" "$HERE/Info.plist" >"$app/Info.plist"
install -m755 "$HERE/open-window.sh" "$app/MacOS/open-window"
install -m644 "$HERE/anyvpn.icns" "$app/Resources/anyvpn.icns"

mkdir -p "$WORK/scripts"
install -m755 "$HERE/preinstall" "$HERE/postinstall" "$WORK/scripts/"

# the application must be installed where the package says, never moved
pkgbuild --analyze --root "$files" "$WORK/components.plist" >/dev/null
plutil -replace 0.BundleIsRelocatable -bool NO "$WORK/components.plist"

pkgbuild --root "$files" --component-plist "$WORK/components.plist" --scripts "$WORK/scripts" \
	--identifier com.cloudtart.anyvpn --version "$VERSION" --install-location / \
	--ownership recommended "$OUT/AnyVPNKillSwitch-macos.pkg"
ls -l "$OUT"
