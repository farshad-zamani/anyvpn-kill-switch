// Package daemon is the protection program of Linux and macOS: the address
// checks, the commands of the command line and of the web window, and the
// protected sites. Everything that touches the system is behind Platform, so
// that the whole program can be tested with a stand-in.
//
// The Windows program (cmd/anyvpn) is separate: it is built around the Windows
// Filtering Platform, a tray icon and a Win32 window.
package daemon

import (
	"net/netip"
	"os/exec"
	"syscall"

	"anyvpn/internal/engine"
)

// Settings tell the platform what stays reachable while the gate is closed and
// how an open gate is limited.
type Settings struct {
	LockMode string       // config.Lock*
	AllowLAN bool         // the local network, except DNS
	Servers  []netip.Addr // VPN servers given by the user
}

// Platform is what the program needs from the operating system. Its methods may
// be called from several goroutines. The engine.Firewall methods are called
// with the engine locked and must not call back into the program.
type Platform interface {
	engine.Firewall

	// Name is the system's name as shown to the user ("Linux", "macOS").
	Name() string
	// Configure applies changed settings at once.
	Configure(Settings) error
	// Maintain keeps an open gate alive (it closes by itself otherwise) and puts
	// back rules another program removed. It is called every two seconds.
	Maintain() (restored bool, err error)
	// Remove takes out every rule of the kill switch.
	Remove() error
	// Leftover reports rules of an earlier run that are still in place.
	Leftover() bool
	// SetLockMode changes the adapter lock; an existing lock is released.
	SetLockMode(mode string)
	// LockStatus says whether traffic is limited to the VPN interface.
	LockStatus() string
	// Servers are the VPN servers reachable while closed: given and found.
	Servers() []netip.Addr

	// Control marks the program's own sockets, which pass the closed gate.
	Control(network, address string, c syscall.RawConn) error
	// Resolvers are the DNS servers of this computer.
	Resolvers() []netip.Addr
	// Fingerprint describes adapters, addresses and routes ("addr <if> <ip>",
	// "best <if>", "route …" lines); any change of it is looked into.
	Fingerprint() (string, bool)
	// Changes tells when the network changed, so that no time passes before the
	// next look. It may return nil.
	Changes() <-chan struct{}
	// Proxy is the desktop's proxy ("https=host:port") and proxy script.
	Proxy() (server, pac string)
	// Notify shows a message to the people at the computer.
	Notify(title, text string, warning bool)
	// TestCommand requests url as an ordinary program would, not as this one.
	TestCommand(url string) (*exec.Cmd, error)

	Sites() SiteSystem
}

// NotifyTester is a platform that can say what became of a message. The window
// uses it to help people whose system does not show the messages.
type NotifyTester interface {
	// NotifyTest sends a message now. The answer is what to tell the user.
	NotifyTest(title, text string) (string, error)
}

// LocationReporter is a platform that can tell whether the location services of
// the system are on: then the computer can be found from the Wi-Fi networks
// around it, whatever address a VPN gives.
type LocationReporter interface {
	// Location is "on", "off", or "" when it cannot be told. It must answer at
	// once: the window asks every second.
	Location() string
}

// SiteSystem is what protected sites need from the system.
type SiteSystem interface {
	// HostsFile is the path of the hosts file.
	HostsFile() string
	// Prepare makes the address blocked sites point to usable.
	Prepare() error
	// Listen is where the responder for protected names listens, UDP and TCP.
	Listen() []string
	// Forward are the servers for other names; none: refuse them.
	Forward() []netip.AddrPort
	// Route sends the lookups of the domains and their subdomains to the
	// responder; Unroute undoes it. Both do nothing if done already.
	Route(domains []string) error
	Unroute() error
	// Suspend is called as the program ends with sites blocked: whatever would
	// break name lookups without the program is undone, the rest stays.
	Suspend()
	// Block rejects traffic to ips (and with quic all UDP port 443) except to
	// exempt; Block(nil, false, nil) lifts it.
	Block(ips []netip.Addr, quic bool, exempt []netip.Addr) error
	// Reset ends the connections open to ips.
	Reset(ips []netip.Addr)
	// Policies keeps browsers on the system's name lookups, or releases them. It
	// reports browsers that keep a policy of their own.
	Policies(on bool) (conflicts []string, err error)
	// Flush empties the system's name cache.
	Flush()
	// Visits are the addresses of this computer's loopback interface that
	// programs are connected to; used when nothing can listen for them.
	Visits() []netip.Addr
}

// nopFirewall is used while protection is off: nothing opens or closes.
type nopFirewall struct{}

func (nopFirewall) Capture()              {}
func (nopFirewall) InterfacesMoved() bool { return false }
func (nopFirewall) Open(bool) error       { return nil }
func (nopFirewall) Close() error          { return nil }
func (nopFirewall) KillConnections()      {}
func (nopFirewall) CanVerifyClosed() bool { return true }
func (nopFirewall) Tunnel(bool) string    { return "" }
