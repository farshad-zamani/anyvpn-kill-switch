package main

// Linux: the kill switch is an nftables table, the program's own packets carry a
// mark, and the dead man's switch is an element with a timeout in the kernel.

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"anyvpn/internal/config"
	"anyvpn/internal/daemon"
	"anyvpn/internal/nft"
	"anyvpn/internal/unixnet"
)

var defaultDirs = daemon.Dirs{Config: "/etc/anyvpn", State: "/var/lib/anyvpn", Run: "/run/anyvpn", Log: "/var/log/anyvpn.log"}

const (
	foundFile    = "found.json"
	browsersFile = "browsers.json"
	deadMan      = 6 * time.Second // refreshed every two seconds
)

type linux struct {
	dirs daemon.Dirs
	log  func(string, ...any)

	mu        sync.Mutex
	gate      nft.Gate // the rules wanted
	installed bool
	mode      string
	lock      []string
	why       string
	given     []netip.Addr
	found     found // servers of VPNs used before
	now       seen  // those of the VPN running at the last look
	ticks     int

	changes chan struct{}

	proxyMu     sync.Mutex
	proxyAt     time.Time
	proxyServer string
	proxyPAC    string

	location location

	sites *linuxSites
}

func newPlatform(dirs daemon.Dirs) (platform, error) {
	if _, err := exec.LookPath("nft"); err != nil {
		return nil, errors.New("the nft command was not found: install nftables")
	}
	p := &linux{dirs: dirs, log: func(string, ...any) {}, mode: config.LockAuto, changes: make(chan struct{}, 1)}
	p.found.load(filepath.Join(dirs.State, foundFile))
	p.sites = &linuxSites{p: p}
	p.watchNetlink()
	return p, nil
}

// startUp has nothing to prepare: the packet mark needs no setup.
func startUp(platform) error { return nil }

// watchdog is not needed: the kernel expires the opening by itself.
func watchdog() {}

func (p *linux) setLog(f func(string, ...any)) { p.log = f }
func (p *linux) stop()                         {}
func (p *linux) Name() string                  { return "Linux" }
func (p *linux) Sites() daemon.SiteSystem      { return p.sites }
func (p *linux) Changes() <-chan struct{}      { return p.changes }

func nftApply(rules string) error { return input(rules, "nft", "-f", "-") }

func (p *linux) tableThere() bool {
	_, err := output("nft", "list", "chain", "inet", nft.Table, "output")
	return err == nil
}

// tunnel reports whether the adapter is a VPN tunnel on this computer.
func (p *linux) tunnel(name string) bool {
	dir := "/sys/class/net/" + name
	if _, err := os.Stat(dir + "/tun_flags"); err == nil {
		return true
	}
	b, err := os.ReadFile(dir + "/type")
	if err != nil {
		return false
	}
	t := strings.TrimSpace(string(b))
	return t == "65534" || t == "512" // no hardware address (WireGuard …), PPP
}

// scan looks for the servers of the VPNs running now. It changes nothing, so
// that it can run without holding up the kill switch.
func (p *linux) scan() seen {
	var now seen
	if tunnelUp(p.tunnel) {
		if out, err := output("wg", "show", "all", "endpoints"); err == nil {
			now.servers = append(now.servers, unixnet.Endpoints(out)...)
		}
		if out, err := output("wg", "show", "all", "fwmark"); err == nil {
			now.marks = unixnet.Marks(out)
		}
		var routes []unixnet.Route
		for _, family := range []string{"-4", "-6"} {
			if out, err := output("ip", "-j", family, "route", "show", "table", "main"); err == nil {
				routes = append(routes, unixnet.Linux([]byte(out))...)
			}
		}
		now.servers = append(now.servers, unixnet.HostRoutes(routes, p.tunnel, p.Resolvers())...)
		now.direct = unixnet.Bypass(routes, p.tunnel)
	}
	if out, err := output("ip", "xfrm", "state"); err == nil {
		now.servers = append(now.servers, unixnet.XfrmPeers(out, isLocal)...)
	}
	return now
}

// remember keeps what a look found, and reports whether the rules must change.
// The caller holds mu.
func (p *linux) remember(now seen) bool {
	changed := !slices.Equal(p.now.direct, now.direct)
	if changed {
		p.log("networks routed around the VPN tunnel: %d (they pass an adapter lock)", len(now.direct))
	}
	p.now = now
	if p.found.add(now.servers, now.marks) {
		p.found.save(filepath.Join(p.dirs.State, foundFile))
		changed = true
	}
	return changed
}

func (p *linux) detect() bool { return p.remember(p.scan()) }

// reachable reports whether the VPN running now can reach its server while the
// gate is closed. The caller holds mu.
func (p *linux) reachable() bool {
	return len(p.given) > 0 || len(p.now.servers) > 0 || len(p.now.marks) > 0
}

// apply writes the wanted rules. The caller holds mu.
func (p *linux) apply() error {
	p.gate.VPN = union(p.given, p.found.Servers)
	p.gate.FWMarks = p.found.Marks
	p.gate.Lock = p.lock
	p.gate.Direct = p.now.direct
	p.gate.Lifetime = deadMan
	if err := nftApply(p.gate.Ruleset()); err != nil {
		return err
	}
	p.installed = true
	return nil
}

func (p *linux) Configure(s daemon.Settings) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.mode, p.given, p.gate.AllowLAN = s.LockMode, s.Servers, s.AllowLAN
	if !p.installed {
		return nil
	}
	return p.apply()
}

func (p *linux) Capture() {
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

func (p *linux) InterfacesMoved() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return lockMoved(p.lock, defaultAdapters())
}

func (p *linux) Open(ipv6 bool) error {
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

func (p *linux) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.gate.Open = false
	return p.apply()
}

// The destinations whose connections are never ended: this computer and, if
// allowed, the local network.
var (
	always = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")}
	local  = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("169.254.0.0/16"),
		netip.MustParsePrefix("fe80::/10"), netip.MustParsePrefix("fc00::/7")}
)

// except is the "ss" filter that leaves out those and the VPN servers.
func (p *linux) except() string {
	keep := slices.Clone(always)
	if p.gate.AllowLAN {
		keep = append(keep, local...)
	}
	for _, a := range union(p.given, p.found.Servers) {
		keep = append(keep, netip.PrefixFrom(a, a.BitLen()))
	}
	return unixnet.ExceptFilter(keep)
}

// KillConnections ends the TCP connections that go to the Internet. Where the
// kernel cannot (they then just stall), the closed rules still hold them back.
func (p *linux) KillConnections() {
	p.mu.Lock()
	filter := p.except()
	p.mu.Unlock()
	if _, err := output("ss", "-K", "-t", "-n", "state", "connected", filter); err != nil {
		p.log("ending connections: %v", err)
	}
}

// Tunnel names the VPN interfaces that carry the Internet, or returns "". PPP
// does not count: it is just as often the modem link itself.
func (p *linux) Tunnel(bool) string {
	now := defaultAdapters()
	vpn := func(i string) bool {
		b, _ := os.ReadFile("/sys/class/net/" + i + "/type")
		return p.tunnel(i) && strings.TrimSpace(string(b)) != "512"
	}
	if len(now) == 0 || !all(now, vpn) {
		return ""
	}
	return strings.Join(now, ",")
}

func (p *linux) CanVerifyClosed() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.reachable() {
		return true
	}
	return !slices.ContainsFunc(defaultAdapters(), p.tunnel)
}

func (p *linux) Maintain() (bool, error) {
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
	if !p.tableThere() {
		return true, p.apply()
	}
	if look && p.gate.Open && p.remember(now) {
		return false, p.apply()
	}
	if !p.gate.Open {
		return false, nil
	}
	if err := nftApply(p.gate.Refresh()); err != nil {
		return false, p.apply()
	}
	return false, nil
}

func (p *linux) Remove() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := nftApply(nft.Delete(nft.Table)); err != nil {
		return err
	}
	p.installed, p.gate.Open, p.lock, p.why = false, false, nil, ""
	return nil
}

func (p *linux) Leftover() bool { return p.tableThere() }

func (p *linux) SetLockMode(mode string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.mode, p.lock, p.why = mode, nil, ""
	if mode == config.LockOff {
		p.why = "turned off"
	}
}

func (p *linux) LockStatus() string {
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

func (p *linux) Servers() []netip.Addr {
	p.mu.Lock()
	defer p.mu.Unlock()
	return union(p.given, p.found.Servers)
}

func (p *linux) Control(_, _ string, c syscall.RawConn) error {
	var err error
	if e := c.Control(func(fd uintptr) {
		err = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, nft.Mark)
	}); e != nil {
		return e
	}
	return err
}

func (p *linux) Resolvers() []netip.Addr {
	list := resolvConf("/run/systemd/resolve/resolv.conf", "/etc/resolv.conf")
	return slices.DeleteFunc(list, func(a netip.Addr) bool { return a.IsLoopback() })
}

// temporary are the IPv6 privacy addresses, which change on their own.
func temporary() func(netip.Addr) bool {
	b, err := os.ReadFile("/proc/net/if_inet6")
	if err != nil {
		return func(netip.Addr) bool { return false }
	}
	rotating := map[netip.Addr]bool{}
	for line := range strings.Lines(string(b)) {
		f := strings.Fields(line)
		if len(f) < 6 || len(f[0]) != 32 {
			continue
		}
		flags, err := strconv.ParseUint(f[4], 16, 32)
		if err != nil || flags&1 == 0 { // IFA_F_TEMPORARY
			continue
		}
		var s []string
		for i := 0; i < 32; i += 4 {
			s = append(s, f[0][i:i+4])
		}
		if a, err := netip.ParseAddr(strings.Join(s, ":")); err == nil {
			rotating[a] = true
		}
	}
	return func(a netip.Addr) bool { return rotating[a] }
}

// defaultRoutes are the default routes of the main table, for the fingerprint.
func defaultRoutes() []string {
	var out []string
	if b, err := os.ReadFile("/proc/net/route"); err == nil {
		for line := range strings.Lines(string(b)) {
			// Iface Destination Gateway Flags RefCnt Use Metric Mask …
			f := strings.Fields(line)
			if len(f) >= 8 && f[1] == "00000000" {
				bits := "/0"
				if f[7] == "00000080" {
					bits = "/1"
				} else if f[7] != "00000000" {
					continue
				}
				out = append(out, "route "+f[0]+" 0.0.0.0"+bits+" "+f[2]+" "+f[6])
			}
		}
	}
	return out
}

func (p *linux) Fingerprint() (string, bool) { return fingerprint(temporary(), defaultRoutes()) }

// watchNetlink reports changes of links, addresses and routes at once.
func (p *linux) watchNetlink() {
	const groups = 1 | 0x10 | 0x40 | 0x100 | 0x400 // link, IPv4 and IPv6 address and route
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_ROUTE)
	if err != nil {
		return // the changes are still seen by looking twice a second
	}
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK, Groups: groups}); err != nil {
		syscall.Close(fd)
		return
	}
	go func() {
		buf := make([]byte, 1<<16)
		for {
			if _, _, err := syscall.Recvfrom(fd, buf, 0); err != nil && err != syscall.ENOBUFS && err != syscall.EINTR {
				return
			}
			select {
			case p.changes <- struct{}{}:
			default:
			}
		}
	}()
}

// person is a signed-in user with a desktop session.
type person struct{ uid, gid uint32 }

func people() []person {
	entries, _ := os.ReadDir("/run/user")
	var out []person
	for _, e := range entries {
		uid, err := strconv.ParseUint(e.Name(), 10, 32)
		if err != nil || uid < 1000 {
			continue
		}
		dir := "/run/user/" + e.Name()
		st, err := os.Stat(dir + "/bus")
		if err != nil {
			continue
		}
		sys, ok := st.Sys().(*syscall.Stat_t)
		if !ok {
			continue
		}
		out = append(out, person{uint32(uid), sys.Gid})
	}
	return out
}

func (p person) env() []string {
	run := fmt.Sprintf("/run/user/%d", p.uid)
	env := []string{"PATH=/usr/bin:/bin", "XDG_RUNTIME_DIR=" + run, "DBUS_SESSION_BUS_ADDRESS=unix:path=" + run + "/bus"}
	if home := homeOf(p.uid); home != "" {
		env = append(env, "HOME="+home)
	}
	return env
}

func homeOf(uid uint32) string {
	b, err := os.ReadFile("/etc/passwd")
	if err != nil {
		return ""
	}
	for line := range strings.Lines(string(b)) {
		f := strings.Split(strings.TrimSpace(line), ":")
		if len(f) >= 6 && f[2] == strconv.FormatUint(uint64(uid), 10) {
			return f[5]
		}
	}
	return ""
}

// notification builds the command that shows a message to one person.
func notification(who person, title, text string, warning bool) *exec.Cmd {
	urgency := "normal"
	if warning {
		urgency = "critical"
	}
	escape := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")
	cmd := exec.Command("notify-send", "-a", appName, "-i", "anyvpn", "-u", urgency, "--", title, escape.Replace(text))
	cmd.Env = who.env()
	asUser(cmd, who.uid, who.gid)
	return cmd
}

func (p *linux) Notify(title, text string, warning bool) {
	if _, err := exec.LookPath("notify-send"); err != nil {
		return
	}
	for _, who := range people() {
		cmd := notification(who, title, text, warning)
		go func() {
			if err := cmd.Start(); err != nil {
				return
			}
			done := make(chan struct{})
			go func() { cmd.Wait(); close(done) }()
			select {
			case <-done:
			case <-time.After(10 * time.Second):
				cmd.Process.Kill()
			}
		}()
	}
}

// NotifyTest sends a message and says what the system answered.
func (p *linux) NotifyTest(title, text string) (string, error) {
	if _, err := exec.LookPath("notify-send"); err != nil {
		return "", errors.New("notify-send is not installed, so no message can be shown (package libnotify-bin, or libnotify)")
	}
	who := people()
	if len(who) == 0 {
		return "", errors.New("no one is signed in to a desktop session")
	}
	for _, w := range who {
		cmd := notification(w, title, text, false)
		var out bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &out
		err := cmd.Start()
		if err == nil {
			timer := time.AfterFunc(8*time.Second, func() { cmd.Process.Kill() })
			err = cmd.Wait()
			timer.Stop()
		}
		if err != nil {
			return "", fmt.Errorf("the message could not be sent: %v %s", err, strings.TrimSpace(out.String()))
		}
	}
	return "A test message was sent. If it does not appear, check that your desktop shows notifications.", nil
}

// Location tells whether the desktop lets programs find where the computer is.
// That is GeoClue, switched on and off in the privacy settings of GNOME and the
// desktops that share its settings; without GeoClue there is nothing to say.
func (p *linux) Location() string { return p.location.get(linuxLocation) }

func linuxLocation() string {
	geoclue := false
	for _, f := range []string{"/usr/libexec/geoclue", "/usr/lib/geoclue", "/usr/lib/geoclue-2.0/geoclue",
		"/usr/lib/systemd/system/geoclue.service", "/lib/systemd/system/geoclue.service"} {
		if _, err := os.Stat(f); err == nil {
			geoclue = true
			break
		}
	}
	if !geoclue {
		return ""
	}
	if _, err := exec.LookPath("gsettings"); err != nil {
		return ""
	}
	answer := ""
	for _, who := range people() {
		cmd := exec.Command("gsettings", "get", "org.gnome.system.location", "enabled")
		cmd.Env = who.env()
		asUser(cmd, who.uid, who.gid)
		out, err := cmd.Output()
		if err != nil {
			continue
		}
		switch unixnet.Location(string(out)) {
		case "on":
			return "on" // one person who allows it is enough
		case "off":
			answer = "off"
		}
	}
	return answer
}

// Proxy reads the desktop's proxy setting (GNOME and those that share it).
func (p *linux) Proxy() (string, string) {
	p.proxyMu.Lock()
	defer p.proxyMu.Unlock()
	if time.Since(p.proxyAt) < 10*time.Second {
		return p.proxyServer, p.proxyPAC
	}
	p.proxyAt, p.proxyServer, p.proxyPAC = time.Now(), "", ""
	if _, err := exec.LookPath("gsettings"); err != nil {
		return "", ""
	}
	for _, who := range people() {
		get := func(schema, key string) string {
			cmd := exec.Command("gsettings", "get", schema, key)
			cmd.Env = who.env()
			asUser(cmd, who.uid, who.gid)
			out, err := cmd.Output()
			if err != nil {
				return ""
			}
			return string(out)
		}
		server, pac := unixnet.GnomeProxy(get)
		if server != "" || pac != "" {
			p.proxyServer, p.proxyPAC = proxyURL(server), pac
			break
		}
	}
	return p.proxyServer, p.proxyPAC
}

// TestCommand is curl run by the user nobody, without the program's mark.
func (p *linux) TestCommand(url string) (*exec.Cmd, error) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		return nil, errors.New("curl is not installed")
	}
	cmd := exec.Command(curl, "-4", "-s", "-o", "/dev/null", "--noproxy", "*", "--max-time", "6", url)
	asUser(cmd, 65534, 65534)
	return cmd, nil
}
