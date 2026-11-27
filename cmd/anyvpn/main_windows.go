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
	"strconv"
	"strings"
)

// version is set by the build script.
var version = "dev"

func main() {
	mode, after := "ui", 0
	if len(os.Args) > 1 {
		mode = strings.ToLower(os.Args[1])
	}
	// "--after <pid>" is passed when a new version takes over from the old one
	if len(os.Args) > 3 && os.Args[2] == "--after" {
		after, _ = strconv.Atoi(os.Args[3])
	}
	switch mode {
	case "ui":
		if after != 0 {
			C.sys_wait_process(C.uint32_t(after), 10000)
		}
		runGUI(after != 0)
		return
	case "daemon":
		runDaemon(after)
		return
	case "panel":
		useConsole(true)
		runPanel()
		return
	}
	// one line commands, run from a terminal
	useConsole(false)
	switch mode {
	case "start": // start in the tray without opening the window
		if err := ensureDaemon(); err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
	case "status", "block", "stop":
		if !show(call(mode, "")) {
			os.Exit(1)
		}
	case "unlock":
		unlock()
	case "version", "--version":
		fmt.Println("AnyVPN Kill Switch", version, "- made by CloudTart, https://cloudtart.com")
	default:
		fmt.Println("usage: AnyVPNKillSwitch [ui|panel|start|status|block|stop|unlock|version]")
	}
}
