#!/bin/sh
# Runs the Linux integration test in a disposable privileged container.
#
#   test/linux/run.sh <anyvpn built for linux>
set -e
here=$(cd "$(dirname "$0")" && pwd)
bin=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
exec docker run --rm --privileged -v "$here:/test:ro" -v "$bin:/anyvpn-bin:ro" ubuntu:24.04 bash -c '
	export DEBIAN_FRONTEND=noninteractive
	apt-get update -qq >/dev/null
	apt-get install -y -qq nftables iproute2 curl iputils-ping python3 wireguard-tools >/dev/null 2>&1
	bash /test/integration.sh /anyvpn-bin'
