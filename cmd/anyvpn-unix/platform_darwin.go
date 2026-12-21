package main

// macOS: the kill switch is a pf anchor. The program's own packets pass because
// it runs with a group of its own. pf rules do not expire, so while the gate is
// open a second process closes it if the program stops being alive.

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"anyvpn/internal/config"
	"anyvpn/internal/daemon"
	"anyvpn/internal/pf"
	"anyvpn/internal/unixnet"
)

var defaultDirs = daemon.Dirs{Config: "/etc/anyvpn", State: "/var/db/anyvpn", Run: "/var/run/anyvpn", Log: "/var/log/anyvpn.log"}

const (
	group     = "_anyvpn"
	foundFile = "found.json"
	// pf counts who switched it on: the kill switch and the sites each hold a token
	gateToken  = "pf.token"
	sitesToken = "pf-sites.token"
	deadMan    = 7 * time.Second // the program says it is alive every two seconds
)

type mac struct {
	dirs daemon.Dirs
	log  func(string, ...any)

	mu        sync.Mutex
	gate      pf.Gate
	installed bool
	mode      string
	lock      []string
	why       string
	given     []netip.Addr
	found     found // servers of VPNs used before
	now       seen  // those of the VPN running at the last look
	ticks     int
	watch     *deadman

	changes chan struct{}

	proxyMu     sync.Mutex
	proxyAt     time.Time
	proxyServer string
	proxyPAC    string

	location location

	sites *macSites
}

// groupID finds the program's group, creating it if needed.
func groupID() (int, error) {
	read := func() (int, error) {
		out, err := output("/usr/bin/dscl", ".", "-read", "/Groups/"+group, "PrimaryGroupID")
		if err != nil {
			return 0, err
		}
		f := strings.Fields(out)
		if len(f) == 0 {
			return 0, errors.New("no group id")
		}
		return strconv.Atoi(f[len(f)-1])
	}
	if id, err := read(); err == nil {
		return id, nil
	}
	if _, err := output("/usr/sbin/dseditgroup", "-q", "-o", "create", group); err != nil {
		return 0, fmt.Errorf("the group %s could not be created: %w", group, err)
	}
	return read()
}

func newPlatform(dirs daemon.Dirs) (platform, error) {
	p := &mac{dirs: dirs, log: func(string, ...any) {}, mode: config.LockAuto, changes: make(chan struct{}, 1)}
	p.found.load(filepath.Join(dirs.State, foundFile))
	p.sites = &macSites{p: p}
	return p, nil
}

func startUp(p platform) error { return p.(*mac).startUp() }

// startUp gives the process its group: the packets of its sockets then pass.
func (p *mac) startUp() error {
	id, err := groupID()
	if err != nil {
		return err
	}
	if err := syscall.Setegid(id); err != nil {
		return fmt.Errorf("the group %s could not be taken: %w", group, err)
	}
	p.watchRoutes()
	return nil
}

func (p *mac) setLog(f func(string, ...any)) { p.log = f }
func (p *mac) Name() string                  { return "macOS" }
func (p *mac) Sites() daemon.SiteSystem      { return p.sites }
func (p *mac) Changes() <-chan struct{}      { return p.changes }

// stop ends the second process as the program ends; the rules stay.
func (p *mac) stop() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.watch.stop()
	p.watch = nil
}

func pfctl(args ...string) (string, error) { return output("/sbin/pfctl", args...) }

func (p *mac) tunnel(name string) bool {
	for _, prefix := range []string{"utun", "tun", "tap", "ppp", "ipsec"} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

// scan looks for the servers of the VPNs running now. It changes nothing, so
// that it can run without holding up the kill switch.
func (p *mac) scan() seen {
	var servers []netip.Addr
	var direct []netip.Prefix
	if tunnelUp(p.tunnel) {
		if out, err := output("wg", "show", "all", "endpoints"); err == nil {
			servers = append(servers, unixnet.Endpoints(out)...)
		}
		var routes []unixnet.Route
		for _, family := range []string{"inet", "inet6"} {
			if out, err := output("/usr/sbin/netstat", "-rn", "-f", family); err == nil {
				routes = append(routes, unixnet.Mac(out)...)
			}
		}
		servers = append(servers, unixnet.HostRoutes(routes, p.tunnel, p.Resolvers())...)
		direct = unixnet.Bypass(routes, p.tunnel)
	}
	if out, err := output("/usr/sbin/scutil", "--nc", "list"); err == nil {
		for _, name := range unixnet.ScutilConnected(out) {
			show, err := output("/usr/sbin/scutil", "--nc", "show", name)
			if err != nil {
				continue
			}
			if a, err := netip.ParseAddr(unixnet.ScutilRemote(show)); err == nil && a.IsGlobalUnicast() {
				servers = append(servers, a)
			}
		}
	}
	return seen{servers: servers, direct: direct}
}

// remember keeps what a look found, and reports whether the rules must change.
// The caller holds mu.
func (p *mac) remember(now seen) bool {
	changed := !slices.Equal(p.now.direct, now.direct)
	if changed {
		p.log("networks routed around the VPN tunnel: %d (they pass an adapter lock)", len(now.direct))
	}
	p.now = now
	if p.found.add(now.servers, nil) {
		p.found.save(filepath.Join(p.dirs.State, foundFile))
		changed = true
	}
	return changed
}

func (p *mac) detect() bool { return p.remember(p.scan()) }

// reachable reports whether the VPN running now can reach its server while the
// gate is closed. The caller holds mu.
func (p *mac) reachable() bool { return len(p.given) > 0 || len(p.now.servers) > 0 }

func (p *mac) rules(open bool) string {
	g := p.gate
	g.Open, g.Group, g.Lock = open, group, p.lock
	g.VPN = union(p.given, p.found.Servers)
	g.Direct = p.now.direct
	return g.Rules()
}

var tokenLine = regexp.MustCompile(`Token : (\d+)`)

// enable switches pf on, keeping the token that lets it be switched off again,
// and makes sure the main rules look at the program's anchors.
func (p *mac) enable(name string) error {
	main, err := pfctl("-sr")
	if err != nil {
		return err
	}
	if !strings.Contains(main, pf.MainAnchor) {
		if strings.TrimSpace(main) != "" {
			return errors.New("the packet filter rules of this Mac do not include " + pf.MainAnchor + "; restore /etc/pf.conf")
		}
		if _, err := pfctl("-f", "/etc/pf.conf"); err != nil {
			return err
		}
	}
	token := filepath.Join(p.dirs.Run, name)
	if p.enabled() && fileThere(token) {
		return nil
	}
	out, err := exec.Command("/sbin/pfctl", "-E").CombinedOutput()
	if err != nil {
		return fmt.Errorf("pfctl -E: %v %s", err, out)
	}
	if m := tokenLine.FindStringSubmatch(string(out)); m != nil {
		os.WriteFile(token, []byte(m[1]), 0o600)
	}
	return nil
}

func (p *mac) enabled() bool {
	info, err := pfctl("-s", "info")
	return err == nil && strings.Contains(info, "Status: Enabled")
}

// release gives a token back; pf goes off again when nothing else holds one.
func (p *mac) release(name string) {
	token := filepath.Join(p.dirs.Run, name)
	if b, err := os.ReadFile(token); err == nil {
		pfctl("-X", strings.TrimSpace(string(b)))
		os.Remove(token)
	}
}

func fileThere(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func (p *mac) load(rules string) error {
	return input(rules, "/sbin/pfctl", "-a", pf.Anchor, "-f", "-")
}

// apply loads the wanted rules. The caller holds mu.
func (p *mac) apply() error {
	if err := p.enable(gateToken); err != nil {
		return err
	}
	if p.gate.Open {
		// the closing rules are in the second process before the gate opens
		if p.watch == nil || !p.watch.send(pf.RulesMessage(p.rules(false))) {
			p.watch.stop()
			w, err := startDeadman()
			if err != nil {
				return fmt.Errorf("the dead man's switch could not be started: %w", err)
			}
			p.watch = w
			if !w.send(pf.RulesMessage(p.rules(false))) {
				return errors.New("the dead man's switch does not answer")
			}
		}
	} else if p.watch != nil {
		p.watch.send(pf.RulesMessage(p.rules(false)))
	}
	if err := p.load(p.rules(p.gate.Open)); err != nil {
		return err
	}
	p.installed = true
	return nil
}

func (p *mac) Configure(s daemon.Settings) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.mode, p.given, p.gate.AllowLAN = s.LockMode, s.Servers, s.AllowLAN
	if !p.installed {
		return nil
	}
	return p.apply()
}

func (p *mac) Capture() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.detect()
	p.lock, p.why = nil, ""
	now := defaultAdapters()
	switch p.mode {
	case config.LockOff:
		p.why = "turned off"
	case config.LockAlways:
		p.lock = now
	default:
		switch {
		case len(now) == 0:
			p.why = "no active network adapter"
		case slices.ContainsFunc(now, func(i string) bool { return !p.tunnel(i) }):
			p.why = "the Internet does not go through a VPN tunnel on this computer"
		case !p.reachable():
			// locking would cut the tunnel from its server for good
			p.why = "the server of your VPN is not known (add it: anyvpn vpn add <address>)"
		default:
			p.lock = now
		}
	}
}

func (p *mac) InterfacesMoved() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return lockMoved(p.lock, defaultAdapters())
}

func (p *mac) Open(ipv6 bool) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.mode == config.LockAlways && len(p.lock) == 0 {
		if p.lock = defaultAdapters(); len(p.lock) == 0 {
			return errors.New("adapter lock: no active network adapter found")
		}
	}
	p.detect()
	p.gate.Open, p.gate.IPv6 = true, ipv6
	return p.apply()
}

func (p *mac) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.gate.Open = false
	err := p.apply()
	pfctl("-F", "states") // a connection with a state would not be filtered again
	return err
}

// KillConnections: the closed rules answer every packet with a reset, so open
// connections end with their next packet.
func (p *mac) KillConnections() { pfctl("-F", "states") }

// Tunnel names the VPN interfaces that carry the Internet, or returns "". PPP
// does not count: it is just as often the modem link itself.
func (p *mac) Tunnel(bool) string {
	now := defaultAdapters()
	vpn := func(i string) bool { return p.tunnel(i) && !strings.HasPrefix(i, "ppp") }
	if len(now) == 0 || !all(now, vpn) {
		return ""
	}
	return strings.Join(now, ",")
}

func (p *mac) CanVerifyClosed() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.reachable() {
		return true
	}
	return !slices.ContainsFunc(defaultAdapters(), p.tunnel)
}

func (p *mac) loaded() bool {
	out, err := pfctl("-a", pf.Anchor, "-sr")
	return err == nil && strings.TrimSpace(out) != ""
}

func (p *mac) Maintain() (bool, error) {
	// now and then, look for a VPN that moved to another server while open
	p.mu.Lock()
	p.ticks++
	look := p.installed && p.gate.Open && p.ticks%5 == 0
	p.mu.Unlock()
	var now seen
	if look {
		now = p.scan()
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.installed {
		return false, nil
	}
	if !p.loaded() || !p.enabled() {
		os.Remove(filepath.Join(p.dirs.Run, gateToken))
		return true, p.apply()
	}
	if look && p.gate.Open && p.remember(now) {
		return false, p.apply()
	}
	if !p.gate.Open {
		return false, nil
	}
	if p.watch == nil || !p.watch.send(pf.Beat) {
		return false, p.apply() // the second process is gone: start another
	}
	// the second process closes the gate if this one stalls: open it again
	return false, p.load(p.rules(true))
}

func (p *mac) Remove() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.watch.stop() // first, or it would close what is being removed
	p.watch = nil
	for _, what := range []string{"rules", "Tables"} {
		if _, err := pfctl("-a", pf.Anchor, "-F", what); err != nil {
			return err
		}
	}
	p.release(gateToken)
	p.installed, p.gate.Open, p.lock, p.why = false, false, nil, ""
	return nil
}

func (p *mac) Leftover() bool { return p.loaded() }

func (p *mac) SetLockMode(mode string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.mode, p.lock, p.why = mode, nil, ""
	if mode == config.LockOff {
		p.why = "turned off"
	}
}

func (p *mac) LockStatus() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.lock) == 0 {
		why := p.why
		if why == "" {
			why = "decided when an address is approved"
		}
		return "off: " + why
	}
	text := "ON: traffic may only use " + strings.Join(p.lock, " and ")
	if n := len(p.now.direct); n > 0 {
		text += fmt.Sprintf(" (and %d networks your VPN routes around it)", n)
	}
	return text
}

func (p *mac) Servers() []netip.Addr {
	p.mu.Lock()
	defer p.mu.Unlock()
	return union(p.given, p.found.Servers)
}

// Control has nothing to do: the sockets carry the program's group.
func (p *mac) Control(_, _ string, _ syscall.RawConn) error { return nil }

func (p *mac) Resolvers() []netip.Addr {
	return slices.DeleteFunc(resolvConf("/etc/resolv.conf"), func(a netip.Addr) bool { return a.IsLoopback() })
}

func (p *mac) Fingerprint() (string, bool) {
	return fingerprint(func(netip.Addr) bool { return false }, nil)
}

// watchRoutes reports changes of the routing socket at once.
func (p *mac) watchRoutes() {
	fd, err := syscall.Socket(syscall.AF_ROUTE, syscall.SOCK_RAW, 0)
	if err != nil {
		return
	}
	syscall.CloseOnExec(fd)
	go func() {
		buf := make([]byte, 1<<14)
		for {
			if _, err := syscall.Read(fd, buf); err != nil && err != syscall.ENOBUFS && err != syscall.EINTR {
				return
			}
			select {
			case p.changes <- struct{}{}:
			default:
			}
		}
	}()
}

// console is the user at the screen, or 0.
func console() uint32 {
	st, err := os.Stat("/dev/console")
	if err != nil {
		return 0
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); ok {
		return sys.Uid
	}
	return 0
}

// notification builds the command that shows a message to the user at the screen.
// The texts are arguments of the script, never part of it.
func notification(uid uint32, title, text string) *exec.Cmd {
	id := strconv.FormatUint(uint64(uid), 10)
	return exec.Command("/bin/launchctl", "asuser", id, "/usr/bin/sudo", "-u", "#"+id, "/usr/bin/osascript",
		"-e", "on run argv", "-e", "display notification (item 2 of argv) with title (item 1 of argv)", "-e", "end run",
		title, text)
}

// Notify shows a message. macOS shows it as coming from Script Editor, and only
// if that is allowed in the notification settings, which the system does not say
// when it is not: so what could be seen is written to the log.
func (p *mac) Notify(title, text string, _ bool) {
	uid := console()
	if uid == 0 {
		return
	}
	go func() {
		if _, err := p.show(uid, title, text); err != nil {
			p.log("notification: %v", err)
		}
	}()
}

// show sends a message and waits for the system tool.
func (p *mac) show(uid uint32, title, text string) (string, error) {
	cmd := notification(uid, title, text)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		return "", err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			return "", fmt.Errorf("%v %s", err, strings.TrimSpace(out.String()))
		}
	case <-time.After(8 * time.Second):
		cmd.Process.Kill()
		return "", errors.New("the system did not answer in time")
	}
	return strings.TrimSpace(out.String()), nil
}

// NotifyTest sends a message and says what the system answered. It cannot know
// whether the message was shown: that needs the notification settings.
func (p *mac) NotifyTest(title, text string) (string, error) {
	uid := console()
	if uid == 0 {
		return "", errors.New("no one is signed in at the screen of this Mac")
	}
	if _, err := p.show(uid, title, text); err != nil {
		return "", fmt.Errorf("the message could not be sent: %w", err)
	}
	return "A test message was sent. If it does not appear, allow Script Editor in System Settings > Notifications, and turn Focus off.", nil
}

// Location tells whether Location Services are on. The setting belongs to the
// location service, which keeps it in its own preferences.
func (p *mac) Location() string { return p.location.get(macLocation) }

func macLocation() string {
	const prefs = "/var/db/locationd/Library/Preferences/ByHost/com.apple.locationd"
	if out, err := output("/usr/bin/defaults", "read", prefs, "LocationServicesEnabled"); err == nil {
		if v := unixnet.Location(out); v != "" {
			return v
		}
	}
	// older systems keep it under the hardware's own name
	out, err := output("/usr/bin/sudo", "-u", "_locationd", "/usr/bin/defaults", "-currentHost", "read",
		"com.apple.locationd", "LocationServicesEnabled")
	if err != nil {
		return ""
	}
	return unixnet.Location(out)
}

func (p *mac) Proxy() (string, string) {
	p.proxyMu.Lock()
	defer p.proxyMu.Unlock()
	if time.Since(p.proxyAt) < 3*time.Second {
		return p.proxyServer, p.proxyPAC
	}
	p.proxyAt = time.Now()
	out, err := output("/usr/sbin/scutil", "--proxy")
	if err != nil {
		return p.proxyServer, p.proxyPAC
	}
	server, pac := unixnet.ScutilProxy(out)
	p.proxyServer, p.proxyPAC = proxyURL(server), pac
	return p.proxyServer, p.proxyPAC
}

// TestCommand is curl run by the user nobody, without the program's group.
func (p *mac) TestCommand(url string) (*exec.Cmd, error) {
	cmd := exec.Command("/usr/bin/curl", "-4", "-s", "-o", "/dev/null", "--noproxy", "*", "--max-time", "6", url)
	const nobody = 4294967294 // -2
	asUser(cmd, nobody, nobody)
	return cmd, nil
}

// deadman is the second process, seen from the program.
type deadman struct {
	cmd  *exec.Cmd
	pipe io.WriteCloser
	done chan struct{}
}

func startDeadman() (*deadman, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(exe, "watchdog")
	// a group of its own: what ends the program must not end this one with it
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	pipe, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	d := &deadman{cmd: cmd, pipe: pipe, done: make(chan struct{})}
	go func() { cmd.Wait(); close(d.done) }()
	return d, nil
}

func (d *deadman) send(message string) bool {
	if d == nil {
		return false
	}
	select {
	case <-d.done:
		return false
	default:
	}
	_, err := io.WriteString(d.pipe, message)
	return err == nil
}

// stop ends the process without it doing anything, and waits for that.
func (d *deadman) stop() {
	if d == nil {
		return
	}
	d.send(pf.Stop)
	select {
	case <-d.done:
	case <-time.After(3 * time.Second):
		d.cmd.Process.Kill()
		<-d.done
	}
	d.pipe.Close()
}

// watchdog is the second process.
func watchdog() {
	pf.Watch(os.Stdin, deadMan, func(rules string) {
		if err := input(rules, "/sbin/pfctl", "-a", pf.Anchor, "-f", "-"); err != nil {
			fmt.Fprintln(os.Stderr, "watchdog:", err)
		}
		pfctl("-F", "states")
		fmt.Fprintln(os.Stderr, "watchdog: the program stopped answering; the Internet is closed")
	})
}

type macSites struct {
	p *mac
}

const (
	resolverDir    = "/etc/resolver"
	resolverHeader = "# AnyVPN Kill Switch: protected site\n"
)

func (s *macSites) HostsFile() string { return "/etc/hosts" }

func (s *macSites) Prepare() error {
	_, err := output("/sbin/ifconfig", "lo0", "alias", "127.53.10.1", "up")
	return err
}

func (s *macSites) Listen() []string          { return []string{"127.0.0.1:5453", "[::1]:5453"} }
func (s *macSites) Forward() []netip.AddrPort { return nil } // only protected domains are sent here
func (s *macSites) Suspend()                  {}
func (s *macSites) Visits() []netip.Addr      { return nil }

// ours are the resolver files the program wrote.
func (s *macSites) ours() []string {
	entries, _ := os.ReadDir(resolverDir)
	var out []string
	for _, e := range entries {
		b, err := os.ReadFile(filepath.Join(resolverDir, e.Name()))
		if err == nil && strings.HasPrefix(string(b), resolverHeader) {
			out = append(out, e.Name())
		}
	}
	return out
}

// Route: a file per domain in /etc/resolver covers the domain and everything
// below it, and keeps blocking when the program is not running.
func (s *macSites) Route(domains []string) error {
	if err := os.MkdirAll(resolverDir, 0o755); err != nil {
		return err
	}
	changed := false
	for _, name := range s.ours() {
		if !slices.Contains(domains, name) {
			if err := os.Remove(filepath.Join(resolverDir, name)); err != nil {
				return err
			}
			changed = true
		}
	}
	content := resolverHeader + "nameserver 127.0.0.1\nport 5453\n"
	var conflict error
	for _, d := range domains {
		path := filepath.Join(resolverDir, d)
		b, err := os.ReadFile(path)
		switch {
		case err == nil && string(b) == content:
		case err == nil && !strings.HasPrefix(string(b), resolverHeader):
			conflict = errors.New(path + " already exists and is not changed; subdomains of " + d + " may open")
		default:
			if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
				return err
			}
			changed = true
		}
	}
	if changed {
		s.Flush()
	}
	return conflict
}

func (s *macSites) Unroute() error {
	removed := false
	for _, name := range s.ours() {
		if err := os.Remove(filepath.Join(resolverDir, name)); err != nil {
			return err
		}
		removed = true
	}
	if removed {
		s.Flush()
	}
	return nil
}

func (s *macSites) Block(ips []netip.Addr, quic bool, exempt []netip.Addr) error {
	if len(ips) == 0 && !quic {
		for _, what := range []string{"rules", "Tables"} {
			if _, err := pfctl("-a", pf.SitesAnchor, "-F", what); err != nil {
				return err
			}
		}
		s.p.mu.Lock()
		defer s.p.mu.Unlock()
		s.p.release(sitesToken)
		return nil
	}
	if err := s.p.enableForSites(); err != nil {
		return err
	}
	return input(pf.Sites{Addresses: ips, QUIC: quic, Exempt: exempt}.Rules(), "/sbin/pfctl", "-a", pf.SitesAnchor, "-f", "-")
}

// enableForSites switches pf on also while protection is off.
func (p *mac) enableForSites() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.enable(sitesToken)
}

func (s *macSites) Reset(ips []netip.Addr) {
	for _, a := range ips {
		any := "0.0.0.0/0"
		if a.Is6() {
			any = "::/0"
		}
		pfctl("-k", any, "-k", a.String())
	}
}

// Policies: browsers on macOS take managed policies only from device management;
// their addresses are blocked and their secure DNS should be off (see README).
func (s *macSites) Policies(bool) ([]string, error) { return nil, nil }

func (s *macSites) Flush() {
	output("/usr/bin/dscacheutil", "-flushcache")
	output("/usr/bin/killall", "-HUP", "mDNSResponder")
}
