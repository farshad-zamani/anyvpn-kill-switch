package main

/*
#include "native.h"
*/
import "C"

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"anyvpn/internal/engine"
)

var errNotRunning = errors.New("the protection program is not running")

func call(cmd, arg string) (response, error) {
	req, _ := json.Marshal(request{cmd, arg})
	buf := make([]byte, 65536)
	n := int(C.sys_pipe_call((*C.char)(unsafe.Pointer(&req[0])), C.int(len(req)),
		(*C.char)(unsafe.Pointer(&buf[0])), C.int(len(buf))))
	var r response
	if n == -1 {
		return r, errNotRunning
	}
	if n < 0 {
		return r, errors.New("cannot talk to the protection program (run as Administrator)")
	}
	return r, json.Unmarshal(buf[:n], &r)
}

func ensureDaemon() error {
	if _, err := call("ping", ""); err == nil {
		return nil
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	fmt.Println("Starting protection in the system tray ...")
	if err := spawn(`"`+exe+`" daemon`, false); err != nil {
		return err
	}
	for i := 0; i < 60; i++ {
		time.Sleep(250 * time.Millisecond)
		if _, err := call("ping", ""); err == nil {
			return nil
		}
	}
	return errors.New("it did not start; see anyvpn.log")
}

const (
	red, green, yellow, reset = "\x1b[91m", "\x1b[92m", "\x1b[93m", "\x1b[0m"
	help                      = `
 State
  status                     state, addresses, country, detectors
  check                      test the address now
  start                      turn protection on
  approve                    review the current address and reconnect
  block                      cut the Internet now
  test                       verify that blocking really works on this PC
 Which addresses are acceptable
  follow ip|country|network  only this address / same country / same country and operator
  country block <code>       never allow Internet from this country (e.g. country block CN)
  country unblock <code>     remove it again
  country allow <code>       always accept addresses in this country
  country unallow <code>     remove it again
  range trust <cidr>         always accept a range, e.g. range trust 203.0.113.0/24
  range trust current [bits] accept the range around the current address (default /24)
  range block <cidr|current> never accept a range
  range remove <cidr>        forget a range
  lookup <ip>                country and operator of an address
 VPN program on this PC
  allow pick                 choose it from a list so it can reconnect while blocked
  allow list | add <path> | remove <n>
  adapter auto|always|off    lock traffic to the current adapter
 Programs online only while protected
  guard pick                 choose running programs
  guard list | add <path> | remove <n>
 Sites open only while protected
  site list | add <domain> | remove <domain or n>
 Other
  autostart on|off           start with Windows
  update [check|install]     look for a new version / install it
  restart                    restart protection (after an update)
  stop                       turn protection OFF (stays in the tray)
  shutdown                   turn protection off and close the program
  exit                       close this window (protection keeps running)
`
)

func show(r response, err error) bool {
	switch {
	case err != nil:
		fmt.Println(red + err.Error() + reset)
		return false
	case !r.OK:
		fmt.Println(red + r.Text + reset)
	default:
		colored := r.Text
		for word, color := range map[string]string{"PROTECTED": green, "BLOCKED": red, "PAUSED": yellow, "OFF": yellow} {
			colored = strings.Replace(colored, "State    : "+word, "State    : "+color+word+reset, 1)
		}
		colored = strings.ReplaceAll(colored, "WARNING  :", yellow+"WARNING  :"+reset)
		fmt.Println(strings.TrimRight(colored, "\n"))
	}
	return r.OK
}

func approveFlow(in *bufio.Scanner) {
	fmt.Println("Reading the current address ...")
	r, err := call("prepare", "")
	if err != nil || !r.OK {
		show(r, err)
		return
	}
	fmt.Println(yellow + "\nCurrent public addresses:" + reset)
	fmt.Print(r.Text)
	fmt.Print("\nType " + green + "y" + reset + " to accept them and reconnect (anything else keeps it blocked): ")
	if !in.Scan() || !strings.EqualFold(strings.TrimSpace(in.Text()), "y") {
		fmt.Println("Not approved.")
		return
	}
	show(call("approve", strconv.Itoa(r.ID)))
}

// pickFlow lets the user allow (cmd "allow") or protect (cmd "guard") a running
// program without typing its path.
func pickFlow(in *bufio.Scanner, cmd string) {
	r, err := call("procs", "")
	if err != nil || !r.OK {
		show(r, err)
		return
	}
	var paths []string
	for _, line := range strings.Split(r.Text, "\n") {
		path, mark, ok := strings.Cut(line, "\t")
		if !ok {
			continue
		}
		paths = append(paths, path)
		note := ""
		if mark == "*" {
			note = green + "  <- connects outside the tunnel: possibly your VPN" + reset
		}
		fmt.Printf("  %2d. %s%s\n", len(paths), path, note)
	}
	if len(paths) == 0 {
		fmt.Println("No programs found. Start your VPN program first.")
		return
	}
	if cmd == "allow" {
		fmt.Println(yellow + "Allow ONLY your VPN program. It stays online while everything else is blocked." + reset)
		fmt.Println(yellow + "For a PROXY type client (system proxy) this lets your browser leak through it." + reset)
	} else {
		fmt.Println(yellow + "The chosen programs get no Internet unless protection is on and shows PROTECTED." + reset)
	}
	fmt.Print("Numbers, separated by spaces (Enter to cancel): ")
	if !in.Scan() {
		return
	}
	picked := 0
	for _, f := range strings.Fields(in.Text()) {
		n, err := strconv.Atoi(strings.Trim(f, ","))
		if err != nil || n < 1 || n > len(paths) {
			continue
		}
		a, err := call(cmd+"-add", paths[n-1])
		if err != nil || !a.OK {
			show(a, err)
			return
		}
		picked++
	}
	if picked == 0 {
		fmt.Println("Cancelled.")
		return
	}
	show(call(cmd+"-list", ""))
}

func runPanel() {
	C.sys_console_init()
	in := bufio.NewScanner(os.Stdin)
	fmt.Println("=== AnyVPN Kill Switch " + version + "  -  by CloudTart.com ===")
	if err := ensureDaemon(); err != nil {
		fmt.Println(red + err.Error() + reset)
		fmt.Print("Press Enter to close.")
		in.Scan()
		return
	}
	for i := 0; i < 30; i++ { // give the first lock a moment
		r, err := call("ping", "")
		if err != nil || r.Text == "off" || engine.State(r.State) != engine.Learning {
			break
		}
		if i == 0 {
			fmt.Println("Reading your address ...")
		}
		time.Sleep(300 * time.Millisecond)
	}
	r, err := call("status", "")
	show(r, err)
	if err == nil && engine.State(r.State) == engine.Blocked {
		approveFlow(in)
	}
	if a, err := call("allow-list", ""); err == nil && strings.HasPrefix(a.Text, "No programs") {
		fmt.Println(yellow + "VPN running on this PC? Type 'allow pick' once and choose it," + reset)
		fmt.Println(yellow + "otherwise it cannot reconnect while the Internet is blocked." + reset)
	}
	if a, err := call("ui", ""); err == nil {
		var u uiState
		if json.Unmarshal([]byte(a.Text), &u) == nil && u.Update.Version != "" {
			fmt.Println(green + "Version " + u.Update.Version + " is available. Type 'update'." + reset)
		}
	}
	fmt.Println("Type 'help' for commands. Closing this window does not stop protection.")
	for {
		fmt.Print("anyvpn> ")
		if !in.Scan() {
			return
		}
		line := strings.TrimSpace(in.Text())
		word, rest, _ := strings.Cut(line, " ")
		rest = strings.TrimSpace(rest)
		switch word = strings.ToLower(word); word {
		case "":
		case "help", "?":
			fmt.Print(help)
		case "exit", "quit":
			return
		case "status", "check", "block", "test", "start":
			show(call(word, ""))
			if word == "start" {
				time.Sleep(time.Second) // the program is handing over to itself
			}
		case "autostart":
			show(call(word, rest))
		case "shutdown":
			fmt.Print("Turn protection off and close the program? type y: ")
			if in.Scan() && strings.EqualFold(strings.TrimSpace(in.Text()), "y") {
				if show(call("quit", "")) {
					return
				}
			}
		case "follow", "country", "range", "adapter", "lookup":
			show(call(word, rest))
		case "approve":
			approveFlow(in)
		case "update":
			if rest == "install" {
				show(call("update-install", ""))
			} else {
				show(call("update-check", ""))
			}
		case "restart":
			if show(call("restart", "")) {
				return
			}
		case "allow":
			sub, arg, _ := strings.Cut(rest, " ")
			if sub == "" {
				sub = "list"
			}
			if strings.EqualFold(sub, "pick") {
				pickFlow(in, "allow")
				continue
			}
			show(call("allow-"+strings.ToLower(sub), arg))
		case "guard":
			sub, arg, _ := strings.Cut(rest, " ")
			if sub == "" {
				sub = "list"
			}
			if strings.EqualFold(sub, "pick") {
				pickFlow(in, "guard")
				continue
			}
			show(call("guard-"+strings.ToLower(sub), arg))
		case "site":
			sub, arg, _ := strings.Cut(rest, " ")
			if sub == "" {
				sub = "list"
			}
			show(call("site-"+strings.ToLower(sub), arg))
		case "stop":
			fmt.Print("Turn protection OFF? type y: ")
			if in.Scan() && strings.EqualFold(strings.TrimSpace(in.Text()), "y") {
				show(call("stop", ""))
				time.Sleep(time.Second)
			}
		default:
			fmt.Println("Unknown command. Type 'help'.")
		}
	}
}

// unlock is the emergency command: remove every filter, also the blocks of the
// protected programs, even if the program is gone.
func unlock() {
	stopRunning()
	if err := removeAll(); err != nil {
		fmt.Println("Failed:", err, "(run this from an Administrator terminal)")
		os.Exit(1)
	}
	fmt.Println("All AnyVPN Kill Switch filters and site blocks removed. The Internet is no longer blocked by this tool.")
	fmt.Println("Protected programs and sites are blocked again the next time the program runs, unless you remove them from its lists.")
}
