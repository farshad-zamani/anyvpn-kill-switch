#!/bin/sh
# The application icon: opens the window in the browser. The system asks for
# administrator rights.
out=$(/usr/local/bin/anyvpn ui 2>&1) || /usr/bin/osascript -e 'on run argv' \
	-e 'display alert "AnyVPN Kill Switch" message (item 1 of argv)' -e 'end run' "$out"
