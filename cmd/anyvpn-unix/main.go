//go:build linux || darwin

// AnyVPN Kill Switch for Linux and macOS keeps the computer online only while its
// public address stays one you accepted, whichever VPN or proxy provides the
// connection. The service does the work; the command "anyvpn" and the window in
// the browser talk to it.
//
// Made by CloudTart (https://cloudtart.com).
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"anyvpn/internal/daemon"
	"anyvpn/internal/webui"
)

// version is set by the build script.
var version = "dev"

// platform is what both systems add to daemon.Platform.
type platform interface {
	daemon.Platform
	setLog(func(string, ...any))
	stop() // the program is ending
}

func dirs() daemon.Dirs {
	d := defaultDirs
	// for tests
	for name, p := range map[string]*string{"ANYVPN_CONFIG_DIR": &d.Config, "ANYVPN_STATE_DIR": &d.State,
		"ANYVPN_RUN_DIR": &d.Run, "ANYVPN_LOG": &d.Log} {
		if v := os.Getenv(name); v != "" {
			*p = v
		}
	}
	return d
}

func socketPath() string { return filepath.Join(dirs().Run, "control.sock") }

// held keeps the lock of this process until it ends.
var held *os.File

// lock waits until no service is running, and keeps others out as long as this
// process lives. A service that is stopping has closed its control socket long
// before it has finished with the firewall.
func lock(wait time.Duration) error {
	if err := os.MkdirAll(dirs().Run, 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(dirs().Run, "lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	for deadline := time.Now().Add(wait); ; time.Sleep(100 * time.Millisecond) {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			held = f
			return nil
		}
		if time.Now().After(deadline) {
			f.Close()
			return errors.New("the protection service is running")
		}
	}
}

const help = `AnyVPN Kill Switch %s - made by CloudTart, https://cloudtart.com

usage: sudo anyvpn <command>      (the window: anyvpn ui)

 State
  status                     state, addresses, country, detectors (the default)
  on | off                   turn protection on or off
  check                      test the address now
  approve [-y]               review the current address and reconnect
  block                      cut the Internet now
  test                       verify that blocking really works on this computer
  notify                     send a test message, to see that the system shows it
  location                   whether the system's location services are on
  autostart on|off           protect from system start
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
  history allow|block|remove <address>
  lookup <ip>                country and operator of an address
 VPN on this computer
  vpn list | add <address or name> | remove <n or server>
                             servers reachable while blocked (many are found by themselves)
  adapter auto|always|off    lock traffic to the VPN adapter
 Sites open only while protected
  site list | add <domain> | remove <domain or n>
 Other
  ui                         open the window in the browser
  log                        show the log
  update                     look for a newer version
  cleanup                    remove every rule and block (used when uninstalling)
  version
`

func main() {
	name, args := "status", []string{}
	if len(os.Args) > 1 {
		name, args = strings.ToLower(os.Args[1]), os.Args[2:]
	}
	switch name {
	case "help", "-h", "--help":
		fmt.Printf(help, version)
		return
	case "version", "--version":
		fmt.Println("AnyVPN Kill Switch", version, "- made by CloudTart, https://cloudtart.com")
		return
	case "ui", "open":
		os.Exit(openWindow())
	}
	if os.Geteuid() != 0 {
		fmt.Fprintf(os.Stderr, "This needs administrator rights: sudo anyvpn %s\n", strings.Join(os.Args[1:], " "))
		os.Exit(1)
	}
	switch name {
	case "daemon":
		os.Exit(runDaemon())
	case "watchdog":
		signal.Ignore(syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
		watchdog()
	case "cleanup":
		os.Exit(cleanup())
	case "log":
		showLog()
	case "ui-url":
		url, err := windowURL()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Println(url)
	default:
		os.Exit(command(name, args))
	}
}

// ---------------------------------------------------------------------------
// the service

func runDaemon() int {
	dir := dirs()
	// after an update the previous service may still be ending
	if err := lock(20 * time.Second); err != nil {
		fmt.Fprintln(os.Stderr, "The protection service is running already, or:", err)
		return 1
	}
	p, err := newPlatform(dir)
	if err == nil {
		err = startUp(p)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	d, err := daemon.New(p, dir, version)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	d.Echo(os.Stderr)
	p.setLog(d.Logf)
	// first of all: a protected computer is closed before anything else happens
	d.Start()

	srv := webui.New(d)
	os.Remove(socketPath())
	old := syscall.Umask(0o177)
	control, err := net.Listen("unix", socketPath())
	syscall.Umask(old)
	if err != nil {
		d.Logf("the control channel could not be created: %v", err)
		d.Close()
		return 1
	}
	server := func(h http.Handler) *http.Server {
		return &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second}
	}
	commands := server(srv.Control())
	go commands.Serve(control)
	port := d.UIPort()
	var window *http.Server
	if l, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port))); err != nil {
		d.Logf("the window is not available: port %d is in use (set ui_port in anyvpn.ini)", port)
	} else {
		window = server(srv.Web(port))
		go window.Serve(l)
	}
	ready()

	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM)
	signal.Ignore(syscall.SIGHUP)
	<-signals

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	commands.Shutdown(ctx)
	if window != nil {
		window.Shutdown(ctx)
	}
	d.Close()
	p.stop()
	os.Remove(socketPath())
	return 0
}

// ready tells systemd that the gate is in place, so that the network is only
// brought up after it.
func ready() {
	name := os.Getenv("NOTIFY_SOCKET")
	if name == "" {
		return
	}
	c, err := net.Dial("unixgram", name)
	if err != nil {
		return
	}
	defer c.Close()
	c.Write([]byte("READY=1"))
}

func cleanup() int {
	// a running service would block the protected sites again at once; one that
	// is just stopping is waited for, or it would undo the cleaning
	wait := 30 * time.Second
	if _, err := call("ping", ""); err == nil {
		wait = 0
	}
	if err := lock(wait); err != nil {
		fmt.Println("Stop the service first:", stopHint())
		return 1
	}
	p, err := newPlatform(dirs())
	if err == nil {
		err = daemon.Cleanup(p, dirs())
	}
	if err != nil {
		fmt.Println("Not everything could be removed:", err)
		return 1
	}
	fmt.Println("All rules and blocks of AnyVPN Kill Switch are removed.")
	return 0
}

// ---------------------------------------------------------------------------
// the command line

var errNotRunning = errors.New("the protection service is not running")

func client() *http.Client {
	return &http.Client{
		Timeout: 90 * time.Second,
		Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socketPath())
		}},
	}
}

func post(path string, in, out any) error {
	b, err := json.Marshal(in)
	if err != nil {
		return err
	}
	r, err := client().Post("http://anyvpn"+path, "application/json", bytes.NewReader(b))
	if err != nil {
		var op *net.OpError
		if errors.As(err, &op) && op.Op == "dial" {
			return errNotRunning
		}
		return err
	}
	defer r.Body.Close()
	if r.StatusCode != http.StatusOK {
		text, _ := io.ReadAll(r.Body)
		return errors.New(strings.TrimSpace(string(text)))
	}
	return json.NewDecoder(r.Body).Decode(out)
}

func call(cmd, arg string) (daemon.Response, error) {
	var r daemon.Response
	err := post("/api/command", daemon.Request{Cmd: cmd, Arg: arg}, &r)
	return r, err
}

func startHint() string {
	if runtime.GOOS == "darwin" {
		return "Start it with: sudo launchctl kickstart -k system/com.cloudtart.anyvpn"
	}
	return "Start it with: sudo systemctl start anyvpn"
}

func stopHint() string {
	if runtime.GOOS == "darwin" {
		return "sudo launchctl bootout system/com.cloudtart.anyvpn"
	}
	return "sudo systemctl stop anyvpn"
}

// show prints the answer and returns the exit code.
func show(r daemon.Response, err error) int {
	if err != nil {
		fmt.Println(err)
		if errors.Is(err, errNotRunning) {
			fmt.Println(startHint())
		}
		return 1
	}
	if r.Text != "" {
		fmt.Println(strings.TrimRight(r.Text, "\n"))
	}
	if !r.OK {
		return 1
	}
	return 0
}

func command(name string, args []string) int {
	rest := strings.Join(args, " ")
	first := ""
	if len(args) > 0 {
		first = strings.ToLower(args[0])
	}
	switch name {
	case "status", "check", "block", "test", "follow", "country", "range", "history", "lookup", "adapter", "autostart", "notify", "location":
		return show(call(name, rest))
	case "on", "start":
		return show(call("start", ""))
	case "off", "stop":
		r, err := call("stop", "")
		if !errors.Is(err, errNotRunning) {
			return show(r, err)
		}
		// without the service the rules of the kill switch are removed directly
		if err := lock(30 * time.Second); err != nil {
			fmt.Println(err)
			return 1
		}
		p, err := newPlatform(dirs())
		if err == nil {
			err = p.Remove()
		}
		if err != nil {
			fmt.Println(err)
			return 1
		}
		os.Remove(filepath.Join(dirs().Run, "protected"))
		fmt.Println("The service is not running. The rules of the kill switch are removed; the Internet is open.")
		return 0
	case "approve":
		return approve(first == "-y" || first == "--yes")
	case "vpn", "site":
		verbs := map[string]string{"": "list", "list": "list", "add": "add", "remove": "remove", "rm": "remove"}
		verb, ok := verbs[first]
		if !ok || (verb != "list" && len(args) < 2) {
			fmt.Printf("use: anyvpn %s list | add <value> | remove <n>\n", name)
			return 1
		}
		value := ""
		if len(args) > 1 {
			value = strings.Join(args[1:], " ")
		}
		return show(call(name+"-"+verb, value))
	case "update":
		return show(call("update-check", ""))
	}
	fmt.Printf("unknown command %q (see: anyvpn help)\n", name)
	return 1
}

func approve(yes bool) int {
	r, err := call("prepare", "")
	if err != nil || !r.OK {
		return show(r, err)
	}
	fmt.Println("Current public addresses:")
	fmt.Print(r.Text)
	if !yes {
		fmt.Print("Approve them and reconnect? [y/N] ")
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		if a := strings.ToLower(strings.TrimSpace(line)); a != "y" && a != "yes" {
			fmt.Println("Nothing changed.")
			return 1
		}
	}
	return show(call("approve", strconv.Itoa(r.ID)))
}

func showLog() {
	b, err := os.ReadFile(dirs().Log)
	if err != nil {
		fmt.Println(err)
		return
	}
	lines := strings.SplitAfter(string(b), "\n")
	if len(lines) > 100 {
		lines = lines[len(lines)-100:]
	}
	fmt.Print(strings.Join(lines, ""))
}

// ---------------------------------------------------------------------------
// the window

func windowURL() (string, error) {
	var link webui.Link
	if err := post("/api/code", struct{}{}, &link); err != nil {
		if errors.Is(err, errNotRunning) {
			return "", errors.New(err.Error() + ". " + startHint())
		}
		return "", err
	}
	if link.Port == 0 {
		return "", errors.New("the window is not available: its port is in use (set ui_port in /etc/anyvpn/anyvpn.ini and restart the service)")
	}
	return fmt.Sprintf("http://127.0.0.1:%d/#code=%s", link.Port, link.Code), nil
}

// asRoot asks for administrator rights with the system's own dialog.
func asRoot(exe string) (string, error) {
	var cmd *exec.Cmd
	if runtime.GOOS == "darwin" {
		// the path is an argument of the script, not part of it
		cmd = exec.Command("/usr/bin/osascript", "-e", "on run argv", "-e",
			`do shell script quoted form of (item 1 of argv) & " ui-url" with prompt "AnyVPN Kill Switch opens its window." with administrator privileges`,
			"-e", "end run", exe)
	} else {
		pkexec, err := exec.LookPath("pkexec")
		if err != nil {
			return "", errors.New("run: sudo anyvpn ui")
		}
		cmd = exec.Command(pkexec, exe, "ui-url")
	}
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		return "", errors.New("administrator rights were not granted")
	}
	return strings.TrimSpace(string(out)), nil
}

func openWindow() int {
	var url string
	var err error
	if os.Geteuid() == 0 {
		url, err = windowURL()
	} else {
		var exe string
		if exe, err = os.Executable(); err == nil {
			url, err = asRoot(exe)
		}
	}
	if err != nil {
		fmt.Println(err)
		return 1
	}
	fmt.Println("The window (this link works once, for two minutes):")
	fmt.Println("  " + url)
	browse(url)
	return 0
}

// browse opens url in the browser of the person at the computer, never of root.
func browse(url string) {
	opener := "xdg-open"
	if runtime.GOOS == "darwin" {
		opener = "open"
	}
	path, err := exec.LookPath(opener)
	if err != nil {
		return
	}
	cmd := exec.Command(path, url)
	if os.Geteuid() == 0 {
		uid, e1 := strconv.ParseUint(os.Getenv("SUDO_UID"), 10, 32)
		gid, e2 := strconv.ParseUint(os.Getenv("SUDO_GID"), 10, 32)
		if e1 != nil || e2 != nil || uid == 0 {
			return
		}
		if runtime.GOOS == "linux" {
			run := fmt.Sprintf("/run/user/%d", uid)
			cmd.Env = append(os.Environ(), "XDG_RUNTIME_DIR="+run, "DBUS_SESSION_BUS_ADDRESS=unix:path="+run+"/bus",
				"HOME=/home/"+os.Getenv("SUDO_USER"))
		}
		asUser(cmd, uint32(uid), uint32(gid))
	}
	cmd.Start()
}
