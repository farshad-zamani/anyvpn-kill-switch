package main

/*
#cgo CFLAGS: -D_WIN32_WINNT=0x0A00
#cgo LDFLAGS: -static -lfwpuclnt -liphlpapi -lws2_32 -ladvapi32 -lshell32 -luser32 -lgdi32 -lcomctl32 -lcomdlg32 -lwininet -lrpcrt4 -lole32
#include <stdlib.h>
#include "native.h"
*/
import "C"

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"anyvpn/internal/config"
	"anyvpn/internal/detect"
	"anyvpn/internal/notice"
)

func wstr(s string) *C.wchar_t {
	p, err := syscall.UTF16PtrFromString(strings.ReplaceAll(s, "\x00", ""))
	if err != nil {
		p, _ = syscall.UTF16PtrFromString("?")
	}
	return (*C.wchar_t)(unsafe.Pointer(p))
}

// wlist builds a C array of wide strings (allocated in C memory).
func wlist(items []string) (**C.wchar_t, func()) {
	if len(items) == 0 {
		return nil, func() {}
	}
	size := unsafe.Sizeof(uintptr(0))
	arr := C.malloc(C.size_t(uintptr(len(items)) * size))
	slots := unsafe.Slice((**C.wchar_t)(arr), len(items))
	for i, s := range items {
		u, err := syscall.UTF16FromString(s)
		if err != nil {
			u = []uint16{0}
		}
		m := C.malloc(C.size_t(len(u) * 2))
		copy(unsafe.Slice((*uint16)(m), len(u)), u)
		slots[i] = (*C.wchar_t)(m)
	}
	return (**C.wchar_t)(arr), func() {
		for _, p := range slots {
			C.free(unsafe.Pointer(p))
		}
		C.free(arr)
	}
}

func wfErr(code C.uint32_t) error {
	if code == 0 {
		return nil
	}
	return fmt.Errorf("Windows error 0x%08X", uint32(code))
}

// cText calls a C function that fills a buffer with a NUL terminated string.
func cText(size int, fill func(*C.char, C.int)) string {
	buf := make([]byte, size)
	fill((*C.char)(unsafe.Pointer(&buf[0])), C.int(len(buf)))
	s := string(buf)
	if i := strings.IndexByte(s, 0); i >= 0 {
		s = s[:i]
	}
	return s
}

func lines(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == '\n' })
}

type adapter struct {
	luid     uint64
	ifType   uint32
	hardware bool
	name     string
}

var instanceSuffix = regexp.MustCompile(` #\d+$`)

// family is the driver name without Windows' instance number.
func (a adapter) family() string { return instanceSuffix.ReplaceAllString(a.name, "") }

// tunnel reports whether a is a VPN tunnel adapter on this computer.
func (a adapter) tunnel() bool {
	const ifTypePropVirtual, ifTypeTunnel = 53, 131
	return !a.hardware && (a.ifType == ifTypePropVirtual || a.ifType == ifTypeTunnel)
}

// vpnTunnel reports whether a is a VPN tunnel: a tunnel that is not one of
// Windows' own ways of carrying IPv6 over IPv4, which leave from the real address.
func (a adapter) vpnTunnel() bool {
	if !a.tunnel() {
		return false
	}
	low := strings.ToLower(a.name)
	for _, k := range []string{"teredo", "6to4", "isatap", "ip-https"} {
		if strings.Contains(low, k) {
			return false
		}
	}
	return true
}

// userTunnel reports whether a is a VPN tunnel whose encrypted traffic is sent
// by an ordinary program, which can be allowed while everything else is locked
// to the tunnel.
func (a adapter) userTunnel() bool {
	if !a.tunnel() {
		return false
	}
	// These send their encrypted traffic from inside the kernel; locking would cut it.
	low := strings.ToLower(a.name)
	for _, k := range []string{"wireguard", "data channel offload", "wan miniport"} {
		if strings.Contains(low, k) {
			return false
		}
	}
	return true
}

func bestAdapters() []adapter {
	var luids [4]C.uint64_t
	n := int(C.net_best_luids(&luids[0], 4))
	var out []adapter
	for i := 0; i < n; i++ {
		out = append(out, adapterOf(uint64(luids[i])))
	}
	return out
}

func adapterOf(luid uint64) adapter {
	a := adapter{luid: luid}
	var ifType C.uint32_t
	var hw C.int
	a.name = cText(512, func(p *C.char, size C.int) {
		if C.net_adapter(C.uint64_t(luid), &ifType, &hw, p, size) == 0 {
			hw = 1 // unknown: never treat it as a tunnel
		}
	})
	a.ifType, a.hardware = uint32(ifType), hw != 0
	return a
}

// winFirewall implements engine.Firewall on top of the Windows Filtering Platform.
type winFirewall struct {
	mu       sync.Mutex
	mode     string // config.Lock*
	allowLan bool
	allow    []string
	locked   []adapter // not empty: the adapter lock is on
	why      string    // why the adapter lock is off
	broken   bool      // the basic permits could not be restored yet
	log      func(string, ...any)

	idle      bool     // protection is off: never build filters of the kill switch
	guard     []string // protected programs: online only while the gate is open
	guardOn   int      // how many of them have persistent block filters
	guardBad  bool     // writing the blocks failed: try again
	gateOpen  bool
	guardLive bool // the permits of the protected programs are in place

	guardMu sync.Mutex // serialises SetGuard; taken before mu, never inside it
}

// autoLock decides whether locking to the tunnel would leave the VPN client able
// to reach its server.
func (f *winFirewall) autoLock(now []adapter) string {
	if len(now) == 0 {
		return "no active network adapter"
	}
	for _, a := range now {
		if !a.userTunnel() {
			return "the Internet does not go through a lockable VPN tunnel on this PC"
		}
	}
	return f.vpnNotAllowed()
}

// vpnNotAllowed returns "" if the VPN program behind the tunnel seems to be
// allowed, otherwise why not.
func (f *winFirewall) vpnNotAllowed() string {
	if len(f.allow) == 0 {
		return "your VPN program is not allowed yet (type: allow pick)"
	}
	allowed := func(path string) bool {
		return slices.ContainsFunc(f.allow, func(a string) bool { return strings.EqualFold(a, path) })
	}
	if outside := bypassers(); len(outside) > 0 {
		if !slices.ContainsFunc(outside, allowed) {
			return "a program that is not allowed connects outside the tunnel, probably the VPN itself"
		}
	} else if !slices.ContainsFunc(networkPrograms(), allowed) {
		return "no allowed program is running"
	}
	return ""
}

// CanVerifyClosed is false when the Internet goes through a tunnel on this PC
// that the closed gate would cut off from its server.
func (f *winFirewall) CanVerifyClosed() bool {
	if f.idle {
		return true
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, a := range bestAdapters() {
		if a.tunnel() && (!a.userTunnel() || f.vpnNotAllowed() != "") {
			return false
		}
	}
	return true
}

// Tunnel names the VPN tunnel adapters that carry the Internet, or returns "".
// IPv6 counts only if ipv6 (the gate keeps it closed otherwise) and if it has a
// route at all.
func (f *winFirewall) Tunnel(ipv6 bool) string {
	if f.idle {
		return ""
	}
	var luid C.uint64_t
	if C.net_best_luid(0, &luid) == 0 || !adapterOf(uint64(luid)).vpnTunnel() {
		return ""
	}
	id := fmt.Sprintf("%x", uint64(luid))
	if ipv6 && C.net_best_luid(1, &luid) != 0 {
		if !adapterOf(uint64(luid)).vpnTunnel() {
			return ""
		}
		id += fmt.Sprintf(",%x", uint64(luid))
	}
	return id
}

// VPNNotAllowed reports whether the Internet goes through a VPN tunnel on this
// PC whose program is not allowed: it then cannot reach its server while the
// gate is closed. Once its program is allowed, even a tunnel that sends from
// inside Windows was seen to reconnect while closed.
func (f *winFirewall) VPNNotAllowed() bool {
	if f.idle {
		return false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, a := range bestAdapters() {
		if a.vpnTunnel() && f.vpnNotAllowed() != "" {
			return true
		}
	}
	return false
}

func (f *winFirewall) Capture() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.locked, f.why = nil, ""
	now := bestAdapters()
	switch f.mode {
	case config.LockOff:
		f.why = "turned off"
	case config.LockAlways:
		f.locked = now
	default:
		if f.why = f.autoLock(now); f.why == "" {
			f.locked = now
		}
	}
}

func (f *winFirewall) InterfacesMoved() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.locked) == 0 {
		return false
	}
	now := bestAdapters()
	if len(now) == 0 {
		return true
	}
	for _, a := range now {
		if slices.ContainsFunc(f.locked, func(l adapter) bool { return l.luid == a.luid }) {
			continue
		}
		// A VPN that reconnects may create its adapter again under a new ID.
		i := slices.IndexFunc(f.locked, func(l adapter) bool { return l.family() != "" && l.family() == a.family() })
		if i < 0 {
			return true
		}
		f.locked[i] = a
	}
	return false
}

func (f *winFirewall) Open(ipv6 bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.mode == config.LockAlways && len(f.locked) == 0 {
		if f.locked = bestAdapters(); len(f.locked) == 0 {
			return errors.New("adapter lock: no active network adapter found")
		}
	}
	var ids []C.uint64_t
	for _, a := range f.locked {
		ids = append(ids, C.uint64_t(a.luid))
	}
	var p *C.uint64_t
	if len(ids) > 0 {
		p = &ids[0]
	}
	v6 := C.int(0)
	if ipv6 {
		v6 = 1
	}
	if err := wfErr(C.wf_open(v6, p, C.int(len(ids)))); err != nil {
		return err
	}
	f.gateOpen = true
	f.permitGuard()
	return nil
}

func (f *winFirewall) Close() error {
	// the kill switch first: it holds back the protected programs too
	err := wfErr(C.wf_close())
	if e := f.revokeGuard(); err == nil {
		err = e
	}
	if err != nil {
		// Could not remove the gate cleanly: drop every permit, then restore the basic ones.
		C.wf_fail_closed()
		f.mu.Lock()
		f.guardLive = false
		f.mu.Unlock()
		if e2 := f.applyBase(); e2 != nil {
			f.log("restoring base filters (will retry): %v", e2)
			f.setBroken(true)
		}
		return err
	}
	return nil
}

// permitGuard lets the protected programs through. The caller holds mu. If it
// fails they stay blocked, which is the safe side.
func (f *winFirewall) permitGuard() {
	if f.idle || (len(f.guard) == 0 && !f.guardLive) {
		return
	}
	arr, free := wlist(f.guard)
	defer free()
	if err := wfErr(C.wf_guard_permit(arr, C.int(len(f.guard)))); err != nil {
		f.log("protected programs stay blocked, their permit failed: %v", err)
		return
	}
	f.guardLive = len(f.guard) > 0
}

func (f *winFirewall) revokeGuard() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.gateOpen = false
	if !f.guardLive {
		return nil
	}
	if err := wfErr(C.wf_guard_permit(nil, 0)); err != nil {
		return err
	}
	f.guardLive = false
	return nil
}

// SetGuard replaces the list of protected programs. Their block filters are
// persistent; the permits exist only while the gate is open.
func (f *winFirewall) SetGuard(apps []string) error {
	f.guardMu.Lock()
	defer f.guardMu.Unlock()
	return f.setGuard(apps)
}

// setGuard needs guardMu. Writing persistent filters can wait for other
// programs' firewall work, so that part is done without mu: the gate must always
// be able to close at once.
func (f *winFirewall) setGuard(apps []string) error {
	if len(apps) == 0 {
		// the permits go first: the sublayer cannot be removed while they use it
		f.mu.Lock()
		if f.guardLive {
			if err := wfErr(C.wf_guard_permit(nil, 0)); err != nil {
				f.mu.Unlock()
				return err
			}
			f.guardLive = false
		}
		f.guard = nil
		f.mu.Unlock()
	}

	var err error
	var added, bad C.int
	// without protected programs there is usually nothing to write at all
	if len(apps) > 0 || C.wf_guard_present() != 0 {
		arr, free := wlist(apps)
		defer free()
		err = wfErr(C.wf_guard_set(arr, C.int(len(apps)), &added, &bad))
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	f.guard = slices.Clone(apps)
	f.guardBad = err != nil
	if err == nil {
		f.guardOn = int(added)
		if bad > 0 {
			f.log("%d protected program path(s) could not be read; they are NOT blocked", int(bad))
		}
	}
	if f.gateOpen {
		f.permitGuard()
	} else {
		f.killGuarded()
	}
	return err
}

// KillGuarded resets the connections of the protected programs.
func (f *winFirewall) KillGuarded() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.killGuarded()
}

// Dropped records that the dynamic filters, permits included, were removed.
func (f *winFirewall) Dropped() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.gateOpen, f.guardLive = false, false
}

// RepairGuard restores persistent blocks that another program removed, or that
// could not be written earlier.
func (f *winFirewall) RepairGuard() {
	f.guardMu.Lock()
	defer f.guardMu.Unlock()
	f.mu.Lock()
	list, n, failed := slices.Clone(f.guard), f.guardOn, f.guardBad
	f.mu.Unlock()
	if !failed && (n == 0 || C.wf_guard_verify(C.int(n)) != 0) {
		return
	}
	f.log("the blocks of the protected programs are being restored")
	if err := f.setGuard(list); err != nil {
		f.log("restoring them: %v", err)
	}
}

// localProxyPort is the port of a system proxy that runs on this computer.
func localProxyPort() int {
	on, server, _ := systemProxy()
	if !on {
		return 0
	}
	u := detect.ProxyURL(server)
	if u == nil {
		return 0
	}
	if h := u.Hostname(); !strings.EqualFold(h, "localhost") {
		if a, err := netip.ParseAddr(h); err != nil || !a.IsLoopback() {
			return 0
		}
	}
	port, _ := strconv.Atoi(u.Port())
	return port
}

// killGuarded resets the connections of the protected programs. The caller holds mu.
func (f *winFirewall) killGuarded() {
	if len(f.guard) == 0 {
		return
	}
	arr, free := wlist(f.guard)
	defer free()
	C.wf_kill_apps(arr, C.int(len(f.guard)), C.int(localProxyPort()))
}

func (f *winFirewall) setBroken(v bool) {
	f.mu.Lock()
	f.broken = v
	f.mu.Unlock()
}

// Repair restores the basic permits if that failed earlier. Without them this
// program could not check the address and would never reopen the Internet.
func (f *winFirewall) Repair() {
	f.mu.Lock()
	broken := f.broken
	f.mu.Unlock()
	if broken && f.applyBase() == nil {
		f.setBroken(false)
		f.log("base filters restored")
	}
}

func (f *winFirewall) KillConnections() {
	f.mu.Lock()
	defer f.mu.Unlock()
	// a protected program is never spared, also if it is listed as a VPN program
	spared := slices.DeleteFunc(slices.Clone(f.allow), func(a string) bool { return containsPath(f.guard, a) })
	arr, free := wlist(spared)
	defer free()
	lan := C.int(0)
	if f.allowLan {
		lan = 1
	}
	C.wf_kill_tcp(arr, C.int(len(spared)), lan)
	f.killGuarded()
}

// containsPath compares Windows paths, which ignore case.
func containsPath(list []string, path string) bool {
	return slices.ContainsFunc(list, func(a string) bool { return strings.EqualFold(a, path) })
}

// SetLock changes the adapter lock mode. An existing lock is released at once;
// a new one is taken at the next Capture.
func (f *winFirewall) SetLock(mode string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.mode, f.locked, f.why = mode, nil, ""
	if mode == config.LockOff {
		f.why = "turned off"
	}
}

// LockStatus describes the adapter lock for the status screen.
func (f *winFirewall) LockStatus() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.idle {
		return "off: protection is off"
	}
	if len(f.locked) == 0 {
		why := f.why
		if why == "" {
			why = "decided when an address is approved"
		}
		return "off: " + why
	}
	var names []string
	for _, a := range f.locked {
		if !slices.Contains(names, a.name) {
			names = append(names, a.name)
		}
	}
	return "ON: traffic may only use " + strings.Join(names, " and ")
}

func (f *winFirewall) SetAllow(apps []string) error {
	f.mu.Lock()
	f.allow = slices.Clone(apps)
	f.mu.Unlock()
	if f.idle {
		return nil
	}
	return f.applyBase()
}

func (f *winFirewall) applyBase() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	arr, free := wlist(f.allow)
	defer free()
	lan := C.int(0)
	if f.allowLan {
		lan = 1
	}
	var bad C.int
	if err := wfErr(C.wf_set_base(arr, C.int(len(f.allow)), lan, &bad)); err != nil {
		return err
	}
	if bad > 0 {
		f.log("%d allowed program path(s) not found; they are NOT permitted", int(bad))
	}
	return nil
}

func netFingerprint() (string, bool) {
	buf := make([]byte, 128*1024)
	n := int(C.net_fingerprint((*C.char)(unsafe.Pointer(&buf[0])), C.int(len(buf))))
	if n < 0 {
		return "", false
	}
	l := strings.Split(string(buf[:n]), "\n")
	slices.Sort(l)
	return strings.Join(l, "\n"), true
}

// systemProxy returns the raw Windows proxy settings.
func systemProxy() (enabled bool, server, pac string) {
	s := cText(8192, func(p *C.char, n C.int) { C.net_proxy(p, n) })
	parts := strings.SplitN(s, "\n", 3)
	for len(parts) < 3 {
		parts = append(parts, "")
	}
	return parts[0] == "1", parts[1], parts[2]
}

func programList(s string) []string {
	var out []string
	for _, p := range lines(s) {
		low := strings.ToLower(p)
		// svchost carries Windows DNS and many services: allowing it would open a hole.
		if strings.HasSuffix(low, `\svchost.exe`) || strings.HasSuffix(low, `\anyvpnkillswitch.exe`) {
			continue
		}
		out = append(out, p)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// programsMu serialises the two C functions below, which use static buffers.
var programsMu sync.Mutex

// networkPrograms lists programs that currently own network sockets.
func networkPrograms() []string {
	programsMu.Lock()
	defer programsMu.Unlock()
	return programList(cText(32*1024, func(p *C.char, n C.int) { C.net_programs(p, n) }))
}

// bypassers lists programs whose connections skip the tunnel adapter.
func bypassers() []string {
	programsMu.Lock()
	defer programsMu.Unlock()
	return programList(cText(16*1024, func(p *C.char, n C.int) { C.net_bypassers(p, n) }))
}

// dnsServers lists the DNS servers of the adapters that are up.
func dnsServers() []netip.Addr {
	var out []netip.Addr
	for _, l := range lines(cText(4096, func(p *C.char, n C.int) { C.net_dns_servers(p, n) })) {
		if a, err := netip.ParseAddr(l); err == nil && !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	return out
}

// awayAfter is how long without keyboard or mouse input counts as nobody at the
// computer.
const awayAfter = time.Minute

// userAway reports whether nobody seems to be at the computer: it is locked, or
// has had no input for awayAfter.
func userAway() bool { return C.sys_user_away(C.uint32_t(awayAfter.Milliseconds())) != 0 }

// notices hands Windows one notification at a time: of several in a row only
// the newest, and none while nobody is at the computer, so that a returning user
// does not get every message that came up meanwhile, one after another.
var notices = &notice.Queue{
	Settle:  700 * time.Millisecond,
	Present: func() bool { return !userAway() },
	Show: func(m notice.Message) {
		w := C.int(0)
		if m.Warning {
			w = 1
		}
		C.tray_balloon(wstr(m.Title), wstr(m.Text), w)
	},
}

func trayBalloon(title, text string, warn bool) {
	notices.Post(notice.Message{Title: title, Text: text, Warning: warn})
}

func msgBox(text, title string, yesNo bool) bool {
	y := C.int(0)
	if yesNo {
		y = 1
	}
	return C.sys_msgbox(wstr(text), wstr(title), y) != 0
}

// askUntil asks a yes/no question that goes away by itself, as No, once stale
// reports true: a question about a block that has ended must not wait on the
// screen for the user.
func askUntil(text, title string, stale func() bool) bool {
	runtime.LockOSThread() // the box belongs to this thread
	defer runtime.UnlockOSThread()
	thread := C.sys_thread_id()
	done := make(chan struct{})
	go func() {
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				if stale() {
					C.sys_msgbox_dismiss(thread)
				}
			}
		}
	}()
	yes := msgBox(text, title, true)
	close(done)
	return yes
}

// windowOpen reports whether the window of the program is open. With flash its
// task bar button flashes, unless it is in front already.
func windowOpen(flash bool) bool {
	f := C.int(0)
	if flash {
		f = 1
	}
	return C.gui_window_open(f) != 0
}

func spawn(cmdline string, newConsole bool) error {
	n := C.int(0)
	if newConsole {
		n = 1
	}
	return wfErr(C.sys_spawn(wstr(cmdline), n))
}

// openURL opens a web page in the user's browser.
func openURL(url string) { C.sys_open(wstr(url)) }

// useConsole gives this window-less program a console to talk through.
func useConsole(newWindow bool) {
	n := C.int(0)
	if newWindow {
		n = 1
	}
	C.sys_console(n)
	if h, err := syscall.GetStdHandle(syscall.STD_OUTPUT_HANDLE); err == nil && h != 0 {
		os.Stdout = os.NewFile(uintptr(h), "stdout")
		os.Stderr = os.Stdout
	}
	if h, err := syscall.GetStdHandle(syscall.STD_INPUT_HANDLE); err == nil && h != 0 {
		os.Stdin = os.NewFile(uintptr(h), "stdin")
	}
}

// runningPrograms returns those of the given programs that have a process.
func runningPrograms(paths []string) []string {
	if len(paths) == 0 {
		return nil
	}
	arr, free := wlist(paths)
	defer free()
	found := make([]byte, len(paths))
	C.sys_running(arr, C.int(len(paths)), (*C.char)(unsafe.Pointer(&found[0])))
	var out []string
	for i, p := range paths {
		if found[i] != 0 {
			out = append(out, p)
		}
	}
	return out
}

// otherCopies finds the other processes called like the program, and ends them
// if asked to. It returns their paths.
func otherCopies(end bool) []string {
	e := C.int(0)
	if end {
		e = 1
	}
	return lines(cText(32*1024, func(p *C.char, n C.int) { C.sys_others(wstr("AnyVPNKillSwitch.exe"), p, n, e) }))
}

// browsePrograms lets the user pick program files in the window.
func browsePrograms() []string {
	const size = 32768
	buf := C.malloc(size * 2)
	defer C.free(buf)
	if C.gui_browse((*C.wchar_t)(buf), size) == 0 {
		return nil
	}
	return lines(wideString((*C.wchar_t)(buf)))
}

// chooseProgram shows a file chooser starting in dir; "" if cancelled.
func chooseProgram(title, dir string) string {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	const size = 32768
	buf := C.malloc(size * 2)
	defer C.free(buf)
	if C.sys_choose_program(wstr(title), wstr(dir), (*C.wchar_t)(buf), size) == 0 {
		return ""
	}
	return wideString((*C.wchar_t)(buf))
}
