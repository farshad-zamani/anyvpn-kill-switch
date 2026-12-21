//go:build linux || darwin

package main

// What Linux and macOS have in common.

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"anyvpn/internal/detect"
	"anyvpn/internal/unixnet"
)

const appName = "AnyVPN Kill Switch"

// all reports whether every name passes ok.
func all(names []string, ok func(string) bool) bool {
	return !slices.ContainsFunc(names, func(n string) bool { return !ok(n) })
}

// output runs a system tool and returns what it printed. A tool that hangs must
// not hold up the kill switch.
func output(name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).Output()
	if err != nil {
		var stderr []byte
		if e, ok := err.(*exec.ExitError); ok {
			stderr = e.Stderr
		}
		return string(out), fmt.Errorf("%s: %v %s", name, err, strings.TrimSpace(string(stderr)))
	}
	return string(out), nil
}

// input runs a system tool with text as its input.
func input(text, name string, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin = strings.NewReader(text)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%s: %v %s", name, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// interfaceTo is the adapter a new connection to ip would use. Connecting a UDP
// socket sends nothing.
func interfaceTo(ip string, addresses map[netip.Addr]string) string {
	c, err := net.Dial("udp", net.JoinHostPort(ip, "53"))
	if err != nil {
		return ""
	}
	defer c.Close()
	a, err := netip.ParseAddrPort(c.LocalAddr().String())
	if err != nil {
		return ""
	}
	return addresses[a.Addr().Unmap().WithZone("")]
}

// adapters are the working network adapters with their addresses.
func adapters() (map[netip.Addr]string, error) {
	list, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	out := map[netip.Addr]string{}
	for _, i := range list {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := i.Addrs()
		if err != nil {
			continue // gone meanwhile
		}
		for _, a := range addrs {
			p, err := netip.ParsePrefix(a.String())
			if err != nil || p.Addr().IsLinkLocalUnicast() {
				continue
			}
			out[p.Addr().Unmap()] = i.Name
		}
	}
	return out, nil
}

// defaultAdapters are the adapters the Internet goes through.
func defaultAdapters() []string {
	addresses, err := adapters()
	if err != nil {
		return nil
	}
	var out []string
	for _, probe := range []string{"1.1.1.1", "2606:4700:4700::1111"} {
		if i := interfaceTo(probe, addresses); i != "" && !slices.Contains(out, i) {
			out = append(out, i)
		}
	}
	return out
}

// fingerprint describes what decides where traffic goes. temporary reports
// addresses that change on their own, and routes adds lines of its own.
func fingerprint(temporary func(netip.Addr) bool, routes []string) (string, bool) {
	addresses, err := adapters()
	if err != nil {
		return "", false
	}
	lines := slices.Clone(routes)
	for a, i := range addresses {
		if !temporary(a) {
			lines = append(lines, "addr "+i+" "+a.String())
		}
	}
	for _, i := range defaultAdapters() {
		lines = append(lines, "best "+i)
	}
	slices.Sort(lines)
	return strings.Join(lines, "\n"), true
}

func resolvConf(paths ...string) []netip.Addr {
	for _, p := range paths {
		if b, err := os.ReadFile(p); err == nil {
			if list := unixnet.ResolvConf(string(b)); len(list) > 0 {
				return list
			}
		}
	}
	return nil
}

func isLocal(a netip.Addr) bool {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, x := range addrs {
		if p, err := netip.ParsePrefix(x.String()); err == nil && p.Addr().Unmap() == a {
			return true
		}
	}
	return false
}

// tunnelUp reports a VPN tunnel that carries an address of its own (the system's
// own tunnel devices have none).
func tunnelUp(tunnel func(string) bool) bool {
	addresses, err := adapters()
	if err != nil {
		return false
	}
	for _, i := range addresses {
		if tunnel(i) {
			return true
		}
	}
	return false
}

// family is an adapter name without its number: a VPN that reconnects may get
// the next one.
func family(name string) string { return strings.TrimRight(name, "0123456789") }

// lockMoved compares the locked adapters with those in use now, and follows a
// tunnel that was created again.
func lockMoved(lock, now []string) bool {
	if len(lock) == 0 {
		return false
	}
	if len(now) == 0 {
		return true
	}
	for _, n := range now {
		if slices.Contains(lock, n) {
			continue
		}
		i := slices.IndexFunc(lock, func(l string) bool { return family(l) != "" && family(l) == family(n) })
		if i < 0 {
			return true
		}
		lock[i] = n
	}
	return false
}

// seen is what one look for the servers of the running VPNs found.
type seen struct {
	servers []netip.Addr
	marks   []uint32
	direct  []netip.Prefix // networks the VPN routes around its tunnel
}

// found keeps the VPN servers seen recently, so that the VPN can reconnect after
// its tunnel, and with it the routes that showed its server, is gone.
type found struct {
	Servers []netip.Addr `json:"servers"`
	Marks   []uint32     `json:"marks,omitempty"`
}

const maxFound = 8

// add puts the new servers first and reports whether the list changed.
func (f *found) add(servers []netip.Addr, marks []uint32) bool {
	before := fmt.Sprint(f.Servers, f.Marks)
	for _, s := range slices.Backward(servers) {
		f.Servers = slices.DeleteFunc(f.Servers, func(x netip.Addr) bool { return x == s })
		f.Servers = slices.Insert(f.Servers, 0, s)
	}
	if len(f.Servers) > maxFound {
		f.Servers = f.Servers[:maxFound]
	}
	if len(marks) > 0 {
		f.Marks = slices.Clone(marks)
	}
	return before != fmt.Sprint(f.Servers, f.Marks)
}

func (f *found) load(path string) {
	if b, err := os.ReadFile(path); err == nil {
		json.Unmarshal(b, f)
	}
}

func (f *found) save(path string) {
	if b, err := json.Marshal(f); err == nil {
		os.WriteFile(path, b, 0o600)
	}
}

func union(a, b []netip.Addr) []netip.Addr {
	out := slices.Concat(a, b)
	slices.SortFunc(out, netip.Addr.Compare)
	return slices.Compact(out)
}

// proxyURL checks that a proxy setting can be used.
func proxyURL(server string) string {
	if detect.ProxyURL(server) == nil {
		return ""
	}
	return server
}

// location keeps what the system said about its location services. Asking runs
// a system tool, so the answer is renewed in the background at most every ten
// seconds, and the window, which asks every second, never waits for it.
type location struct {
	mu      sync.Mutex
	at      time.Time
	last    string
	reading bool
}

// get returns the last answer of read: "on", "off" or "".
func (l *location) get(read func() string) string {
	l.mu.Lock()
	if l.reading || (!l.at.IsZero() && time.Since(l.at) < 10*time.Second) {
		defer l.mu.Unlock()
		return l.last
	}
	l.reading = true
	first := l.at.IsZero()
	l.mu.Unlock()
	done := make(chan struct{})
	go func() {
		v := read()
		l.mu.Lock()
		l.at, l.last, l.reading = time.Now(), v, false
		l.mu.Unlock()
		close(done)
	}()
	if first { // the first answer is worth a short wait
		select {
		case <-done:
		case <-time.After(3 * time.Second):
		}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.last
}

// asUser makes a command run with the rights of a user, without root's groups.
func asUser(cmd *exec.Cmd, uid, gid uint32) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: gid, Groups: []uint32{}}}
}
