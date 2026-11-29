#!/bin/sh
# Cross-build the Windows program on Linux with Go 1.24+ and mingw-w64.
# (The Linux and macOS programs are built by packaging/*/build.sh.)
set -e
cd "$(dirname "$0")"
VERSION="${1:-$(cat VERSION)}"
go test ./internal/...
export CGO_ENABLED=1 GOOS=windows GOARCH=amd64 CC=x86_64-w64-mingw32-gcc
trap 'rm -f cmd/anyvpn/rsrc_windows_amd64.syso cmd/anyvpn/anyvpn.gen.rc' EXIT
COMMA="$(echo "${VERSION%%-*}" | tr . ,),0"
sed "s/@VER_COMMA@/$COMMA/; s/@VER@/$VERSION/" cmd/anyvpn/anyvpn.rc.in > cmd/anyvpn/anyvpn.gen.rc
(cd cmd/anyvpn && x86_64-w64-mingw32-windres anyvpn.gen.rc -O coff -o rsrc_windows_amd64.syso)
go build -trimpath -ldflags "-s -w -H windowsgui -X main.version=$VERSION" -o AnyVPNKillSwitch.exe ./cmd/anyvpn
sha256sum AnyVPNKillSwitch.exe
