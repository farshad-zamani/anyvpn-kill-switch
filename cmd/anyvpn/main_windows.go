// AnyVPN Kill Switch keeps the computer online only while its public address
// stays one you accepted, whichever VPN or proxy provides the connection.
//
// Made by CloudTart (https://cloudtart.com).
package main

/*
#include "native.h"
*/
import "C"

import (
	"fmt"
	"os"
	"strings"
)

// version is set by the build script.
var version = "dev"

func main() {
	mode := "ui"
	var args []string
	if len(os.Args) > 1 {
		mode, args = strings.ToLower(os.Args[1]), os.Args[2:]
	}
	arg := func(i int) string {
		if i < len(args) {
			return args[i]
		}
		return ""
	}
	switch mode {
	case "ui":
		m := parseStartMode(args)
		if m.after != 0 {
			C.sys_wait_process(C.uint32_t(m.after), 10000)
		}
		runGUI(m.after != 0)
		return
	case "daemon":
		runDaemon(parseStartMode(args))
		return
	case "panel":
		useConsole(true)
		runPanel()
		return
	// used by the installer; they print nothing
	case "setup-query":
		os.Exit(setupQuery())
	case "setup-stop":
		os.Exit(setupStop(arg(0)))
	case "setup-finish":
		os.Exit(setupFinish(arg(0)))
	case "uninstall":
		os.Exit(uninstall())
	}
	// one line commands, run from a terminal
	useConsole(false)
	switch mode {
	case "start": // protect from the tray without opening the window
		err := ensureDaemon()
		if err == nil && setupQuery() == setupOff {
			if !show(call("start", "")) {
				os.Exit(1)
			}
		}
		if err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
	case "status", "block", "stop":
		if !show(call(mode, "")) {
			os.Exit(1)
		}
	case "shutdown": // turn protection off and leave the tray
		if !show(call("quit", "")) {
			os.Exit(1)
		}
	case "unlock":
		unlock()
	case "version", "--version":
		fmt.Println("AnyVPN Kill Switch", version, "- made by CloudTart, https://cloudtart.com")
	default:
		fmt.Println("usage: AnyVPNKillSwitch [ui|panel|start|status|block|stop|shutdown|unlock|version]")
	}
}
