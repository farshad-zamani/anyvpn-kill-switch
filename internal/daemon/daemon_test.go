package daemon

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"anyvpn/internal/engine"
	"anyvpn/internal/update"
)

// fake is a system in memory.
type fake struct {
	mu        sync.Mutex
	installed bool // rules are in place
	open      bool
	servers   []netip.Addr
	given     []netip.Addr
	network   string
	notes     []string

	hosts    string
	listen   string
	routed   []string
	blocked  []netip.Addr
	policies bool
}

func (f *fake) with(edit func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	edit()
}

func (f *fake) Capture()                 {}
func (f *fake) InterfacesMoved() bool    { return false }
func (f *fake) KillConnections()         {}
func (f *fake) CanVerifyClosed() bool    { return true }
func (f *fake) Tunnel(bool) string       { return "" }
func (f *fake) Name() string             { return "Test" }
func (f *fake) SetLockMode(string)       {}
func (f *fake) LockStatus() string       { return "off: test" }
func (f *fake) Resolvers() []netip.Addr  { return nil }
func (f *fake) Changes() <-chan struct{} { return nil }
func (f *fake) Proxy() (string, string)  { return "", "" }
func (f *fake) Sites() SiteSystem        { return f }
func (f *fake) Maintain() (bool, error)  { return false, nil }
func (f *fake) Open(bool) error          { f.with(func() { f.installed, f.open = true, true }); return nil }
func (f *fake) Close() error             { f.with(func() { f.installed, f.open = true, false }); return nil }
func (f *fake) Remove() error            { f.with(func() { f.installed, f.open = false, false }); return nil }
func (f *fake) Leftover() (rules bool)   { f.with(func() { rules = f.installed }); return }
func (f *fake) Configure(s Settings) error {
	f.with(func() { f.given = s.Servers })
	return nil
}
func (f *fake) Servers() (out []netip.Addr) {
	f.with(func() { out = slices.Concat(f.servers, f.given) })
	return
}
func (f *fake) Fingerprint() (s string, ok bool) {
	f.with(func() { s = f.network })
	return s, true
}
func (f *fake) Notify(title, text string, _ bool) {
	f.with(func() { f.notes = append(f.notes, title+": "+text) })
}
func (f *fake) TestCommand(string) (*exec.Cmd, error) { return nil, errors.New("no curl here") }

// Control keeps the test on this computer.
func (f *fake) Control(_, address string, _ syscall.RawConn) error {
	if a, err := netip.ParseAddrPort(address); err != nil || !a.Addr().IsLoopback() {
		return errors.New("no network in tests: " + address)
	}
	return nil
}

func (f *fake) HostsFile() string         { return f.hosts }
func (f *fake) Prepare() error            { return nil }
func (f *fake) Listen() []string          { return []string{f.listen} }
func (f *fake) Forward() []netip.AddrPort { return nil }
func (f *fake) Suspend()                  {}
func (f *fake) Flush()                    {}
func (f *fake) Reset([]netip.Addr)        {}
func (f *fake) Visits() []netip.Addr      { return nil }
func (f *fake) Route(domains []string) error {
	f.with(func() { f.routed = slices.Clone(domains) })
	return nil
}
func (f *fake) Unroute() error { f.with(func() { f.routed = nil }); return nil }
func (f *fake) Block(ips []netip.Addr, _ bool, _ []netip.Addr) error {
	f.with(func() { f.blocked = ips })
	return nil
}
func (f *fake) Policies(on bool) ([]string, error) {
	f.with(func() { f.policies = on })
	return nil, nil
}

// service answers the address checks.
type service struct {
	mu sync.Mutex
	ip string
}

func (s *service) set(ip string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ip = ip
}

func (s *service) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fmt.Fprintln(w, s.ip)
}

const (
	home  = "93.184.216.34"
	other = "151.101.1.140"
)

type world struct {
	t       *testing.T
	f       *fake
	dirs    Dirs
	service *service
}

func newWorld(t *testing.T) *world {
	s := &service{ip: home}
	web := httptest.NewServer(s)
	t.Cleanup(web.Close)
	root := t.TempDir()
	dirs := Dirs{Config: filepath.Join(root, "etc"), State: filepath.Join(root, "state"), Run: filepath.Join(root, "run"),
		Log: filepath.Join(root, "log")}
	os.MkdirAll(dirs.Config, 0o755)
	ini := "interval = 1\nmax_unverified = 3\ntripwire = false\nudp_check = false\nupdate_check = false\n" +
		"service4 = " + web.URL + "/\nservice6 = http://[::1]:9/\n"
	if err := os.WriteFile(filepath.Join(dirs.Config, iniFile), []byte(ini), 0o600); err != nil {
		t.Fatal(err)
	}
	hosts := filepath.Join(root, "hosts")
	os.WriteFile(hosts, []byte("127.0.0.1 localhost\n"), 0o644)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listen := l.Addr().String()
	l.Close()
	old := webAddresses
	webAddresses = [2]string{"127.0.0.1:0", "127.0.0.1:0"}
	t.Cleanup(func() { webAddresses = old })
	w := &world{t: t, f: &fake{hosts: hosts, listen: listen, network: "addr 1 a\nbest 1\n"}, dirs: dirs, service: s}
	t.Cleanup(func() {
		if t.Failed() {
			log, _ := os.ReadFile(dirs.Log)
			t.Logf("log:\n%s", log)
		}
	})
	return w
}

func (w *world) start() *Daemon {
	d, err := New(w.f, w.dirs, "1.3.0")
	if err != nil {
		w.t.Fatal(err)
	}
	d.Start()
	w.t.Cleanup(d.Close)
	return d
}

func (w *world) until(what string, ok func() bool) {
	w.t.Helper()
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if ok() {
			return
		}
	}
	w.t.Fatal("never happened: " + what)
}

func (w *world) gate() (open bool) {
	w.f.with(func() { open = w.f.open })
	return
}

func (w *world) reaches(d *Daemon, st engine.State) {
	w.t.Helper()
	w.until("state "+st.String(), func() bool { return d.cur.Load().eng.State() == st && (st != engine.Armed || w.gate()) })
}

func (w *world) must(d *Daemon, cmd, arg string) Response {
	w.t.Helper()
	r := d.Handle(Request{Cmd: cmd, Arg: arg})
	if !r.OK {
		w.t.Fatalf("%s %s: %s", cmd, arg, r.Text)
	}
	return r
}

func TestProtectionFromOffToBlockedAndBack(t *testing.T) {
	w := newWorld(t)
	d := w.start()
	if r := w.must(d, "ping", ""); r.Text != "off" {
		t.Fatal("starts protected although nothing asked for it")
	}
	if r := d.Handle(Request{Cmd: "approve"}); r.OK {
		t.Fatal("approved while off")
	}

	w.must(d, "start", "")
	w.reaches(d, engine.Armed)
	if v := d.View(); v.Color != ColorGreen || v.Current != home || len(v.Rows) != 1 || v.Rows[0].Status != rowNow {
		t.Fatalf("%+v", v)
	}

	// another address: closed at once
	w.service.set(other)
	w.reaches(d, engine.Blocked)
	if w.gate() {
		t.Fatal("open with an address that is not accepted")
	}
	// the accepted one again: open by itself
	w.service.set(home)
	w.reaches(d, engine.Armed)

	// ending the program keeps the computer closed
	d.Close()
	if w.gate() || !w.f.Leftover() {
		t.Fatal("ending the program opened the Internet")
	}

	// the next start waits for an accepted address and does not take a new one
	w.service.set(other)
	d = w.start()
	if r := w.must(d, "ping", ""); r.Text != "on" {
		t.Fatal(r.Text)
	}
	w.reaches(d, engine.Blocked)
	time.Sleep(1500 * time.Millisecond)
	if w.gate() {
		t.Fatal("opened on an address never accepted")
	}

	// the user approves it
	r := w.must(d, "prepare", "")
	if !strings.Contains(r.Text, other) {
		t.Fatal(r.Text)
	}
	w.must(d, "approve", fmt.Sprint(r.ID))
	w.reaches(d, engine.Armed)

	// a change of the network closes first and opens after checking
	w.f.with(func() { w.f.network = "addr 2 b\nbest 2\n" })
	w.until("pause", func() bool { return strings.Contains(readFile(w.dirs.Log), "paused") })
	w.reaches(d, engine.Armed)

	w.must(d, "stop", "")
	if w.f.Leftover() {
		t.Fatal("rules left after turning off")
	}
	if r := w.must(d, "ping", ""); r.Text != "off" {
		t.Fatal(r.Text)
	}
	// turned off stays off after a restart, even with autostart
	w.must(d, "autostart", "on")
	d.Close()
	d = w.start()
	if r := w.must(d, "ping", ""); r.Text != "off" {
		t.Fatal("turned on again although the user turned it off")
	}
	// after a reboot (the run directory is empty) autostart protects, closed first
	d.Close()
	os.RemoveAll(w.dirs.Run)
	w.service.set(home)
	d = w.start()
	if r := w.must(d, "ping", ""); r.Text != "on" {
		t.Fatal(r.Text)
	}
	// the accepted address was remembered (the one approved last)
	w.reaches(d, engine.Blocked)
	w.service.set(other)
	w.reaches(d, engine.Armed)
}

// Turning protection on takes a new address only on the first use ever.
func TestTurningOnNeverTakesANewAddress(t *testing.T) {
	w := newWorld(t)
	d := w.start()
	w.must(d, "start", "")
	w.reaches(d, engine.Armed)
	w.must(d, "stop", "")

	// another address, for example another VPN
	w.service.set(other)
	w.must(d, "start", "")
	w.reaches(d, engine.Blocked)
	time.Sleep(1500 * time.Millisecond)
	if w.gate() {
		t.Fatal("a new address was accepted without the user")
	}
	// the accepted one: opens by itself
	w.service.set(home)
	w.reaches(d, engine.Armed)

	// removed while protection is off: not accepted any more
	w.must(d, "stop", "")
	w.must(d, "history", "remove "+home)
	w.must(d, "start", "")
	w.reaches(d, engine.Blocked)
	time.Sleep(4500 * time.Millisecond)
	if w.gate() {
		t.Fatal("a removed address was accepted again")
	}
	if v := d.View(); len(v.Rows) != 0 {
		t.Fatal("listed again", v.Rows)
	}
}

func readFile(path string) string {
	b, _ := os.ReadFile(path)
	return string(b)
}

func TestBlockedCountryNeverOpens(t *testing.T) {
	w := newWorld(t)
	d := w.start()
	r := w.must(d, "lookup", home)
	cc := strings.TrimPrefix(r.Text, home+": ")[:2]
	w.must(d, "country", "block "+cc)
	w.must(d, "start", "")
	w.until("closed", func() bool { return d.View().Color == ColorRed })
	time.Sleep(2500 * time.Millisecond)
	if w.gate() {
		t.Fatal("opened in a blocked country")
	}
	if v := d.View(); !slices.Equal(v.Blocked, []string{cc}) {
		t.Fatal(v.Blocked)
	}
}

// query asks the responder for the IPv4 address of name.
func query(t *testing.T, server, name string) []byte {
	q := []byte{0, 7, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, label := range strings.Split(name, ".") {
		q = append(append(q, byte(len(label))), label...)
	}
	q = append(q, 0, 0, 1, 0, 1)
	var d net.Dialer
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	c, err := d.DialContext(ctx, "udp", server)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	c.Write(q)
	buf := make([]byte, 1500)
	n, err := c.Read(buf)
	if err != nil || binary.BigEndian.Uint16(buf) != 7 {
		return nil
	}
	return buf[:n]
}

func TestProtectedSites(t *testing.T) {
	w := newWorld(t)
	d := w.start()
	w.must(d, "site-add", "https://Example.test/path")
	routed := func() (r []string) {
		w.f.with(func() { r = w.f.routed })
		return
	}
	hosts := func() string { return readFile(w.f.hosts) }

	// off: the sites are blocked, subdomains included
	w.until("blocked", func() bool {
		return slices.Equal(routed(), []string{"example.test"}) && strings.Contains(hosts(), "www.example.test")
	})
	w.until("answered", func() bool {
		r := query(t, w.f.listen, "deep.sub.example.test")
		return r != nil && r[7] == 1 && r[len(r)-4] == 127
	})
	if r := query(t, w.f.listen, "elsewhere.test"); r == nil || r[3]&0x0f != 5 {
		t.Fatalf("a name that is not protected was not refused: %x", r)
	}

	w.must(d, "start", "")
	w.reaches(d, engine.Armed)
	w.until("open", func() bool { return routed() == nil && hosts() == "127.0.0.1 localhost\n" })
	if v := d.View(); !v.SitesOpen {
		t.Fatal("shown as blocked")
	}

	w.service.set(other)
	w.reaches(d, engine.Blocked)
	w.until("blocked again", func() bool { return routed() != nil && strings.Contains(hosts(), "example.test") })

	// ending the program keeps them blocked
	d.Close()
	if !strings.Contains(hosts(), "example.test") || routed() == nil {
		t.Fatal("sites opened by ending the program")
	}
	if err := Cleanup(w.f, w.dirs); err != nil {
		t.Fatal(err)
	}
	if hosts() != "127.0.0.1 localhost\n" || routed() != nil || w.f.Leftover() {
		t.Fatalf("cleanup left things behind: %q", hosts())
	}
}

func TestVPNServers(t *testing.T) {
	w := newWorld(t)
	d := w.start()
	w.must(d, "start", "")
	w.reaches(d, engine.Armed)
	r := w.must(d, "vpn-add", "203.0.113.5:51820, 2001:db8::5")
	if !strings.Contains(r.Text, "203.0.113.5") {
		t.Fatal(r.Text)
	}
	var given []netip.Addr
	w.f.with(func() { given = w.f.given })
	if len(given) != 2 {
		t.Fatal(given)
	}
	w.must(d, "vpn-remove", "1")
	if v := d.View(); len(v.Servers) != 1 {
		t.Fatal(v.Servers)
	}
	if r := d.Handle(Request{Cmd: "vpn-add", Arg: "not a server!"}); r.OK {
		t.Fatal("accepted nonsense")
	}
}

// A test message works with protection off, and reaches the people at the computer.
func TestTestMessage(t *testing.T) {
	w := newWorld(t)
	d := w.start()
	w.must(d, "notify", "")
	var notes []string
	w.f.with(func() { notes = slices.Clone(w.f.notes) })
	if len(notes) != 1 || !strings.Contains(notes[0], "test message") {
		t.Fatal(notes)
	}
}

// located is the stand-in system with location services.
type located struct {
	*fake
	on string
}

func (l located) Location() string { return l.on }

func TestLocation(t *testing.T) {
	w := newWorld(t)
	d := w.start()
	if r := w.must(d, "location", ""); !strings.Contains(r.Text, "cannot tell") || d.View().Location != "" {
		t.Fatal("a system that cannot tell:", r.Text, d.View().Location)
	}
	for _, c := range []struct{ on, says string }{{"on", "can be located"}, {"off", "are off"}, {"", "cannot be told"}} {
		w2 := newWorld(t)
		d2, err := New(located{w2.f, c.on}, w2.dirs, "1.3.0")
		if err != nil {
			t.Fatal(err)
		}
		d2.Start()
		if r := w2.must(d2, "location", ""); !strings.Contains(r.Text, c.says) {
			t.Errorf("%q: %s", c.on, r.Text)
		}
		if got := d2.View().Location; got != c.on {
			t.Errorf("%q: the window shows %q", c.on, got)
		}
		d2.Close()
	}
}

func TestUpdateCheckOnlyWhileProtected(t *testing.T) {
	old := latest
	defer func() { latest = old }()
	asked := 0
	latest = func(context.Context, string, string) (update.Release, error) {
		asked++
		return update.Release{Version: "9.0.0", Page: "https://example.test/release"}, nil
	}
	w := newWorld(t)
	d := w.start()
	if r := d.Handle(Request{Cmd: "update-check"}); r.OK || asked != 0 {
		t.Fatal("checked while not protected")
	}
	w.must(d, "start", "")
	w.reaches(d, engine.Armed)
	if r := w.must(d, "update-check", ""); !strings.Contains(r.Text, "9.0.0") {
		t.Fatal(r.Text)
	}
	if v := d.View(); v.Update.Version != "9.0.0" {
		t.Fatal(v.Update)
	}
}

func TestSelfTestNeverAsksThisComputer(t *testing.T) {
	for want, services := range map[string][]string{
		"https://1.1.1.1/cdn-cgi/trace": {"https://example.test/ip", "https://1.1.1.1/cdn-cgi/trace"},
		"http://10.200.0.1:8080/":       {"http://10.200.0.1:8080/"},
		"http://1.1.1.1/":               {"http://127.0.0.1:8765/", "http://[::1]:9/", "https://api.example.test"},
	} {
		if got := testAddress(services); got != want {
			t.Fatal(services, got)
		}
	}
}
