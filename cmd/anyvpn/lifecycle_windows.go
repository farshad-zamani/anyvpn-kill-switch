package main

/*
#include "native.h"
*/
import "C"

// Everything about how the program starts, stops and hands over: protection on,
// off but still in the tray, remembering the accepted addresses, and Windows
// startup.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"anyvpn/internal/autostart"
	"anyvpn/internal/detect"
	"anyvpn/internal/engine"
	"anyvpn/internal/policy"
)

// startMode says how the protection program was started.
type startMode struct {
	after   int  // process that is handing over, if not zero
	boot    bool // started by Windows: stay closed until an accepted address is seen
	standby bool // protection off, only waiting in the tray
	updated bool // started by the setup program over a running copy
}

func parseStartMode(args []string) startMode {
	var m startMode
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--after":
			if i+1 < len(args) {
				m.after, _ = strconv.Atoi(args[i+1])
				i++
			}
		case "--boot":
			m.boot = true
		case "--standby":
			m.standby = true
		case "--updated":
			m.updated = true
		}
	}
	return m
}

// hidden runs a Windows tool without showing a console.
func hidden(name string, args ...string) ([]byte, error) {
	cmd := exec.Command(filepath.Join(os.Getenv("SystemRoot"), "System32", name), args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	return cmd.CombinedOutput()
}

func autostartEnabled() bool {
	_, err := hidden("schtasks.exe", "/Query", "/TN", autostart.TaskName)
	return err == nil
}

// setAutostart creates or removes the task that starts exe when the user signs in.
func setAutostart(exe string, on bool) error {
	if !on {
		if !autostartEnabled() {
			return nil
		}
		if out, err := hidden("schtasks.exe", "/Delete", "/TN", autostart.TaskName, "/F"); err != nil {
			return fmt.Errorf("could not remove the startup task: %s", strings.TrimSpace(string(out)))
		}
		return nil
	}
	// beside the program: a folder as protected as the program itself
	file := filepath.Join(filepath.Dir(exe), "startup-task.tmp")
	if err := os.WriteFile(file, autostart.File(exe), 0o600); err != nil {
		return err
	}
	defer os.Remove(file)
	if out, err := hidden("schtasks.exe", "/Create", "/TN", autostart.TaskName, "/XML", file, "/F"); err != nil {
		return fmt.Errorf("could not create the startup task: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

// protectedFolder reports whether only Administrators can change the folder of
// the program. A program that starts with Windows with Administrator rights
// should live in such a folder.
func protectedFolder(exe string) bool {
	low := strings.ToLower(filepath.Dir(exe)) + `\`
	for _, v := range []string{"ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"} {
		if root := os.Getenv(v); root != "" && strings.HasPrefix(low, strings.ToLower(root)+`\`) {
			return true
		}
	}
	return false
}

func (d *daemon) autostartCmd(arg string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(arg)) {
	case "":
	case "on":
		if err := setAutostart(d.exe, true); err != nil {
			return "", err
		}
		d.logf("start with Windows: on")
	case "off":
		if err := setAutostart(d.exe, false); err != nil {
			return "", err
		}
		d.logf("start with Windows: off")
	default:
		return "", errors.New("use: autostart on | off")
	}
	d.autostart.Store(autostartEnabled())
	d.updateTray()
	if d.autostart.Load() {
		return "Start with Windows: on. Protection starts when you sign in.", nil
	}
	return "Start with Windows: off.", nil
}

// The approvals are kept so that after a restart of Windows or of the program
// the Internet opens again on the same address, and only there.
const memoryFile = "anyvpn-state.json"

func (d *daemon) loadMemory() engine.Memory {
	var m engine.Memory
	b, err := os.ReadFile(filepath.Join(d.dir, memoryFile))
	if err == nil {
		err = json.Unmarshal(b, &m)
	}
	if err != nil && !os.IsNotExist(err) {
		d.logf("the remembered addresses could not be read: %v", err)
		return engine.Memory{}
	}
	return m
}

// saveMemory writes the approvals if they changed. clean is a deliberate stop,
// after which a manual block no longer applies.
func (d *daemon) saveMemory(clean bool) {
	if d.standby {
		return
	}
	m, ok := d.eng.Memory()
	if !ok {
		return
	}
	if clean {
		m.Manual = false
	}
	d.writeMemory(m)
}

// forgetRemembered takes an address out of what the next start would accept,
// while protection is off and no engine holds the approvals.
func (d *daemon) forgetRemembered(ip netip.Addr) {
	if m := d.loadMemory(); len(m.Approved) > 0 {
		m.Forget(d.cfg.Rules(), ip)
		d.writeMemory(m)
	}
}

func (d *daemon) writeMemory(m engine.Memory) {
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return
	}
	d.memMu.Lock()
	defer d.memMu.Unlock()
	if bytes.Equal(b, d.memLast) {
		return
	}
	path := filepath.Join(d.dir, memoryFile)
	if err = os.WriteFile(path+".tmp", b, 0o644); err == nil {
		err = os.Rename(path+".tmp", path)
	}
	if err != nil {
		d.logf("saving the accepted addresses: %v", err)
		return
	}
	d.memLast = b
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

const offText = "Protection is off. Turn it on first."

// runStandby waits in the tray with protection off. The Internet is open, except
// for the protected programs.
func (d *daemon) runStandby() {
	d.standby = true
	d.tripOn, d.stun, d.popupOn = false, nil, false
	d.fw = &winFirewall{idle: true, mode: d.cfg.LockAdapter, allowLan: d.cfg.AllowLAN, allow: d.cfg.Allow, log: d.logf}
	if err := d.fw.SetGuard(d.cfg.Guard); err != nil {
		d.logf("blocking the protected programs: %v", err)
		d.warns = append(d.warns, "the protected programs could not be blocked: "+err.Error())
	}
	d.prober = detect.NewProber(d.cfg.Services4, d.cfg.Services6, userAgent())
	d.prober.Servers = dnsServers // for the addresses of protected sites
	d.eng = engine.New(nopFirewall{}, d.db, d.options(), func(engine.Event) {}, time.Now)
	d.eng.OnAccept = func(netip.Addr, policy.Location) {}
	if C.sys_pipe_listen() == 0 {
		fatal("The control channel for the panel could not be created.")
	}
	d.logf("protection is off; waiting in the tray")
	go d.serve()
	go func() {
		time.Sleep(500 * time.Millisecond) // until the tray window exists
		d.updateTray()
		go d.guardLoop()
		go d.siteLoop()
		go d.saveHistory()
		go d.watchAdapters()
		for range time.Tick(2 * time.Second) {
			d.updateTray()
		}
	}()
	runtime.LockOSThread()
	if C.tray_run() == 0 {
		d.logf("tray could not be created")
		os.Exit(1) // the protected programs stay blocked; the Internet is open
	}
}

// exitSoon leaves after the answer to the caller has been sent.
func exitSoon() {
	go func() {
		time.Sleep(400 * time.Millisecond)
		C.tray_quit()
		time.Sleep(300 * time.Millisecond)
		os.Exit(0)
	}()
}

// handTo starts the program again in another mode; the new one waits for this
// process to end.
func (d *daemon) handTo(args string) error {
	return spawn(`"`+d.exe+`" daemon`+args+` --after `+strconv.Itoa(os.Getpid()), false)
}

// start turns protection on from the tray.
func (d *daemon) start() (string, error) {
	if !d.standby {
		return "Protection is already on.", nil
	}
	if err := d.handTo(""); err != nil {
		return "", err
	}
	d.logf("turning protection on")
	d.quit.Store(true)
	d.hist.Flush()
	exitSoon()
	return "Turning protection on …", nil
}

// shutdown removes every filter of the kill switch. With stay the program remains
// in the tray with protection off; without it, it ends. The blocks of the
// protected programs remain in both cases.
func (d *daemon) shutdown(stay bool) error {
	if d.standby {
		if stay {
			return nil
		}
		d.logf("closed by user")
		d.quit.Store(true)
		d.closeSites(false)
		d.hist.Flush()
		exitSoon()
		return nil
	}
	d.quit.Store(true)
	d.eng.SetStopped(true) // nothing may rebuild what is about to be removed
	if err := wfErr(C.wf_remove_all()); err != nil {
		d.logf("removing filters: %v", err)
		d.eng.SetStopped(false)
		d.quit.Store(false)
		return err
	}
	// the permits of the protected programs are gone with the filters
	d.fw.Dropped()
	d.fw.KillGuarded()
	d.closeSites(false)
	d.saveMemory(true)
	d.logf("protection stopped by user")
	d.hist.Flush()
	if stay {
		if err := d.handTo(" --standby"); err != nil {
			d.logf("the tray icon could not stay: %v", err)
		}
	}
	exitSoon()
	return nil
}

// handover ends the program but leaves the block filters in place, so the
// Internet stays closed until the next version takes over. The installer uses it.
func (d *daemon) handover() {
	d.quit.Store(true)
	if !d.standby {
		d.eng.SetStopped(true)
		d.saveMemory(false)
	}
	d.closeSites(false)
	d.hist.Flush()
	d.logf("handing over to a new version")
	exitSoon()
}

func (d *daemon) standbyStatus() string {
	var b strings.Builder
	b.WriteString("State    : OFF\n")
	b.WriteString("Next     : type 'start' to turn protection on\n")
	b.WriteString(d.policyText())
	fmt.Fprintf(&b, "Programs : %d protected program(s) have no Internet now\n", len(d.cfg.Guard))
	fmt.Fprintf(&b, "Sites    : %d protected site(s) are blocked now\n", len(d.cfg.Sites))
	for _, w := range d.warns {
		fmt.Fprintf(&b, "WARNING  : %s\n", w)
	}
	return b.String()
}
