package main

/*
#include "native.h"
*/
import "C"

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"anyvpn/internal/config"
	"anyvpn/internal/engine"
	"anyvpn/internal/policy"
)

type request struct {
	Cmd string
	Arg string
}

type response struct {
	OK    bool
	Text  string
	State int
	ID    int
}

type pending struct {
	cand      policy.Candidate
	countries map[netip.Addr]string
	epoch     uint64
	at        time.Time
	id        int
}

// prepare collects the addresses the user is going to approve.
func (d *daemon) prepare() (string, int, error) {
	if d.eng.State() == engine.Armed {
		return "", 0, errors.New("already protected and open; nothing to approve")
	}
	cand, countries, epoch := d.survey()
	if !direct(cand) {
		return "", 0, errors.New("could not read any public address. Check the connection. If your VPN runs on this PC, allow it with 'allow pick', then try again")
	}
	if err := d.usable(cand); err != nil {
		return "", 0, fmt.Errorf("this connection cannot be approved: %w", err)
	}
	d.pend = pending{cand: cand, countries: countries, epoch: epoch, at: time.Now(), id: d.pend.id + 1}
	var b strings.Builder
	for _, c := range policy.Channels {
		for _, ip := range cand[c] {
			fmt.Fprintf(&b, "  %-6s %s  (%s)\n", c, ip, d.eng.Locate(ip))
		}
	}
	if len(cand[policy.IPv6]) == 0 {
		b.WriteString("  ipv6   none (will be blocked)\n")
	}
	if d.prober.Proxy() != nil && len(cand[policy.Proxy]) == 0 {
		b.WriteString("  proxy  unknown now; the first result after reconnecting will be locked\n")
	}
	return b.String(), d.pend.id, nil
}

// approve locks exactly the addresses shown to the user, after checking them again.
func (d *daemon) approve(id int) error {
	if id != d.pend.id || d.pend.cand == nil || time.Since(d.pend.at) > 2*time.Minute {
		return errors.New("that list expired; run approve again")
	}
	p := d.pend
	d.pend.cand = nil
	again, countries, epoch := d.survey()
	if err := d.usable(again); err != nil {
		return err
	}
	if epoch != p.epoch || !direct(again) || !d.eng.Covers(p.cand, again) {
		return errors.New("the address or the network changed again; run approve once more and check the new value.\nIf your VPN keeps rotating addresses, try 'follow network' first")
	}
	for ip, cc := range p.countries {
		countries[ip] = cc
	}
	return d.eng.Lock(p.cand, countries, epoch, d.prober.Proxy() != nil, false)
}

// change edits the configuration, applies it and saves it.
func (d *daemon) change(edit func(c *config.Config)) error {
	next := d.cfg
	next.Allow = slices.Clone(next.Allow)
	next.BlockCountry = slices.Clone(next.BlockCountry)
	next.AllowCountry = slices.Clone(next.AllowCountry)
	next.Guard = slices.Clone(next.Guard)
	next.Sites = slices.Clone(next.Sites)
	next.BlockRanges = slices.Clone(next.BlockRanges)
	next.TrustRanges = slices.Clone(next.TrustRanges)
	edit(&next)
	d.cfg = next
	d.publishConfig()
	d.eng.SetOptions(d.options())
	if err := config.Save(d.ini, d.cfg); err != nil {
		return fmt.Errorf("applied, but not saved: %w", err)
	}
	return nil
}

func (d *daemon) policyText() string {
	var b strings.Builder
	list := func(p []netip.Prefix) string {
		var s []string
		for _, x := range p {
			s = append(s, x.String())
		}
		if len(s) == 0 {
			return "none"
		}
		return strings.Join(s, ", ")
	}
	names := func(cc []string) string {
		if len(cc) == 0 {
			return "none"
		}
		return strings.Join(cc, ", ")
	}
	fmt.Fprintf(&b, "Follow   : %s   (auto resume %v)\n", d.cfg.Follow, d.cfg.AutoResume)
	fmt.Fprintf(&b, "Blocked  : countries: %s | ranges: %s\n", names(d.cfg.BlockCountry), list(d.cfg.BlockRanges))
	fmt.Fprintf(&b, "Trusted  : countries: %s | ranges: %s\n", names(d.cfg.AllowCountry), list(d.cfg.TrustRanges))
	return b.String()
}

func (d *daemon) status() string {
	var b strings.Builder
	b.WriteString(d.eng.Report())
	b.WriteString(d.policyText())

	checks := d.cfg.Interval
	udp := "off"
	if d.cfg.UDPCheck {
		d.udp.mu.Lock()
		udp = "no answer yet"
		if time.Since(d.udp.ok) < 5*time.Second {
			udp = fmt.Sprintf("ok %d ms", d.udp.rtt.Milliseconds())
			if 5*d.interval <= d.maxAge {
				checks *= 2
			}
		} else if d.udp.err != "" {
			udp = "not answering"
		}
		d.udp.mu.Unlock()
	}
	trip := "off"
	if d.cfg.Tripwire {
		var parts []string
		for _, s := range d.trip.Status() {
			if s.Up {
				parts = append(parts, fmt.Sprintf("%s %d ms", s.Host, s.RTT.Milliseconds()))
			} else {
				parts = append(parts, s.Host+" down")
			}
		}
		trip = strings.Join(parts, ", ")
		if trip == "" {
			trip = "connecting"
		}
	}
	fmt.Fprintf(&b, "Tripwire : %s\n", trip)
	fmt.Fprintf(&b, "UDP check: %s\n", udp)
	fmt.Fprintf(&b, "Checks   : full address check every %s\n", checks)
	fmt.Fprintf(&b, "Adapter  : lock %s\n", d.fw.LockStatus())
	fmt.Fprintf(&b, "Allowed  : %d program(s) stay online while blocked\n", len(d.cfg.Allow))
	fmt.Fprintf(&b, "Protected: %d program(s) and %d site(s) work only while protected\n", len(d.cfg.Guard), len(d.cfg.Sites))
	if p := d.sites.blocker.lastProblem(); p != "" {
		fmt.Fprintf(&b, "WARNING  : protected sites: %s\n", p)
	}
	if d.autostart.Load() {
		b.WriteString("Startup  : starts with Windows\n")
	}
	if on, server, pac := systemProxy(); on || pac != "" {
		fmt.Fprintf(&b, "Sysproxy : enabled=%v %s %s\n", on, server, pac)
	}
	if d.db != nil {
		fmt.Fprintf(&b, "Geo data : %s, IP to location by DB-IP (db-ip.com)\n", d.db.Date())
	}
	if !d.fw.CanVerifyClosed() {
		b.WriteString("WARNING  : the VPN tunnel on this PC cannot reconnect while the Internet is blocked.\n" +
			"           Allow its program (allow pick). Kernel-mode tunnels cannot be allowed: use 'stop' to reconnect them.\n")
	}
	for _, w := range d.warns {
		fmt.Fprintf(&b, "WARNING  : %s\n", w)
	}
	return b.String()
}

func (d *daemon) followCmd(arg string) (string, error) {
	f := policy.Follow(strings.ToLower(strings.TrimSpace(arg)))
	switch f {
	case "":
		return d.policyText(), nil
	case policy.FollowIP, policy.FollowCountry, policy.FollowNetwork:
	default:
		return "", errors.New("use: follow ip | country | network")
	}
	if err := d.change(func(c *config.Config) { c.Follow = f }); err != nil {
		return "", err
	}
	return d.policyText(), nil
}

func (d *daemon) countryCmd(arg string) (string, error) {
	f := strings.Fields(strings.ToLower(arg))
	if len(f) == 0 || f[0] == "list" {
		return d.policyText(), nil
	}
	verb := f[0]
	if len(f) < 2 || !slices.Contains([]string{"block", "unblock", "allow", "unallow"}, verb) {
		return "", errors.New("use: country block|unblock|allow|unallow <code> | country list")
	}
	var codes []string
	for _, s := range f[1:] {
		cc, err := config.NormalizeCountry(strings.Trim(s, ","))
		if err != nil {
			return "", err
		}
		if d.db != nil && !d.db.Known(cc) {
			return "", fmt.Errorf("%s is not a country code in the location data", cc)
		}
		codes = append(codes, cc)
	}
	err := d.change(func(c *config.Config) {
		for _, cc := range codes {
			same := func(x string) bool { return x == cc }
			if verb != "unallow" {
				c.BlockCountry = slices.DeleteFunc(c.BlockCountry, same)
			}
			if verb != "unblock" {
				c.AllowCountry = slices.DeleteFunc(c.AllowCountry, same)
			}
			switch verb {
			case "block":
				c.BlockCountry = append(c.BlockCountry, cc)
			case "allow":
				c.AllowCountry = append(c.AllowCountry, cc)
			}
		}
		slices.Sort(c.BlockCountry)
		slices.Sort(c.AllowCountry)
	})
	if err != nil {
		return "", err
	}
	return d.policyText(), nil
}

func (d *daemon) rangeCmd(arg string) (string, error) {
	usage := errors.New("use: range trust|block <cidr> | range trust|block current [bits] | range remove <cidr> | range list")
	f := strings.Fields(strings.ToLower(arg))
	if len(f) == 0 || f[0] == "list" {
		return d.policyText(), nil
	}
	if len(f) < 2 || (f[0] != "trust" && f[0] != "block" && f[0] != "remove") {
		return "", usage
	}
	var ranges []netip.Prefix
	if f[1] == "current" && f[0] != "remove" {
		bits := 24
		if len(f) > 2 {
			n, err := strconv.Atoi(strings.TrimPrefix(f[2], "/"))
			if err != nil || n < 16 || n > 32 {
				return "", errors.New("bits must be 16..32")
			}
			bits = n
		}
		for _, ip := range d.eng.CurrentAddresses()[policy.IPv4] {
			if reason, bad := d.eng.Forbidden(ip); bad && f[0] == "trust" {
				return "", errors.New("refused: " + reason)
			}
			p, _ := ip.Prefix(bits)
			ranges = append(ranges, p)
		}
		if len(ranges) == 0 {
			return "", errors.New("no current IPv4 address; run 'check' first")
		}
	} else {
		p, err := config.ParseRange(f[1])
		if err != nil {
			return "", err
		}
		ranges = []netip.Prefix{p}
	}
	err := d.change(func(c *config.Config) {
		for _, p := range ranges {
			same := func(x netip.Prefix) bool { return x == p }
			c.TrustRanges = slices.DeleteFunc(c.TrustRanges, same)
			c.BlockRanges = slices.DeleteFunc(c.BlockRanges, same)
			switch f[0] {
			case "trust":
				c.TrustRanges = append(c.TrustRanges, p)
			case "block":
				c.BlockRanges = append(c.BlockRanges, p)
			}
		}
	})
	if err != nil {
		return "", err
	}
	return d.policyText(), nil
}

func (d *daemon) lookupCmd(arg string) (string, error) {
	ip, err := netip.ParseAddr(strings.TrimSpace(arg))
	if err != nil {
		return "", errors.New("use: lookup <ip address>")
	}
	text := fmt.Sprintf("%s: %s", ip, d.eng.Locate(ip))
	if reason, bad := d.eng.Forbidden(ip); bad {
		text += "\nBLOCKED by your settings: " + reason
	}
	return text, nil
}

func (d *daemon) adapterCmd(arg string) (string, error) {
	m := strings.ToLower(strings.TrimSpace(arg))
	switch m {
	case "":
		return "Adapter lock " + d.fw.LockStatus(), nil
	case config.LockAuto, config.LockAlways, config.LockOff:
	default:
		return "", errors.New("use: adapter auto | always | off")
	}
	d.fw.SetLock(m)
	if err := d.change(func(c *config.Config) { c.LockAdapter = m }); err != nil {
		return "", err
	}
	d.eng.Rearm()
	return "Adapter lock " + d.fw.LockStatus(), nil
}

// programs lists network programs; those connecting outside a tunnel are marked.
func programs() string {
	outside := bypassers()
	var b strings.Builder
	for _, p := range networkPrograms() {
		mark := ""
		if slices.Contains(outside, p) {
			mark = "*"
		}
		fmt.Fprintf(&b, "%s\t%s\n", p, mark)
	}
	return b.String()
}

func (d *daemon) allowCmd(r request) (string, error) {
	list := slices.Clone(d.cfg.Allow)
	switch r.Cmd {
	case "allow-add":
		path := strings.Trim(strings.TrimSpace(r.Arg), `"`)
		st, err := os.Stat(path)
		if err != nil || st.IsDir() || !filepath.IsAbs(path) {
			return "", errors.New("give the full path of an existing .exe file")
		}
		if containsPath(d.cfg.Guard, path) {
			return "", errors.New("this is a protected program: it cannot also stay online while blocked.\nRemove it from the protected programs first")
		}
		if !containsPath(list, path) {
			list = append(list, path)
		}
	case "allow-remove":
		n, err := strconv.Atoi(strings.TrimSpace(r.Arg))
		if err != nil || n < 1 || n > len(list) {
			return "", errors.New("give the number shown by 'allow list'")
		}
		list = slices.Delete(list, n-1, n)
	}
	if r.Cmd != "allow-list" {
		if err := d.fw.SetAllow(list); err != nil {
			return "", err
		}
		if err := d.change(func(c *config.Config) { c.Allow = list }); err != nil {
			return "", err
		}
		d.eng.Rearm()
	}
	if len(list) == 0 {
		return "No programs are allowed through while blocked.", nil
	}
	var b strings.Builder
	b.WriteString("Allowed even while blocked:\n")
	for i, p := range list {
		fmt.Fprintf(&b, "  %d. %s\n", i+1, p)
	}
	return b.String(), nil
}

func (d *daemon) handle(r request) response {
	// These must answer while a check or an approval is running.
	switch r.Cmd {
	case "ui":
		return response{OK: true, Text: d.uiSnapshot(), State: int(d.eng.State())}
	case "update-check", "update-install":
		if d.standby {
			return response{Text: offText}
		}
		f := d.checkUpdate
		if r.Cmd == "update-install" {
			f = d.installUpdate
		}
		text, err := f()
		if err != nil {
			return response{Text: err.Error(), State: int(d.eng.State())}
		}
		return response{OK: true, Text: text, State: int(d.eng.State())}
	}
	d.opMu.Lock()
	defer d.opMu.Unlock()
	res := response{OK: true}
	fail := func(err error) { res.OK, res.Text = false, err.Error() }
	reply := func(text string, err error) {
		if err != nil {
			fail(err)
		} else {
			res.Text = text
		}
	}
	if d.quit.Load() {
		return response{Text: "the program is closing; try again"}
	}
	if d.standby {
		switch r.Cmd {
		case "check", "prepare", "approve", "block", "test", "restart":
			return response{Text: offText}
		}
	}
	switch r.Cmd {
	case "ping":
		res.Text = "on"
		if d.standby {
			res.Text = "off"
		}
	case "status":
		if d.standby {
			res.Text = d.standbyStatus()
		} else {
			res.Text = d.status()
		}
	case "check":
		d.survey()
		res.Text = d.status()
	case "prepare":
		text, id, err := d.prepare()
		res.ID = id
		reply(text, err)
	case "approve":
		id, _ := strconv.Atoi(r.Arg)
		reply("Approved. Internet is open and the new address is locked.", d.approve(id))
	case "block":
		d.eng.ManualBlock()
		res.Text = "Internet blocked. Use 'approve' to reconnect."
	case "test":
		res.Text = d.selfTest()
	case "procs":
		res.Text = programs()
	case "allow-list", "allow-add", "allow-remove":
		reply(d.allowCmd(r))
	case "guard-list", "guard-add", "guard-remove":
		reply(d.guardCmd(r))
	case "site-list", "site-add", "site-remove":
		reply(d.siteCmd(r))
	case "autostart":
		reply(d.autostartCmd(r.Arg))
	case "follow":
		reply(d.followCmd(r.Arg))
	case "country":
		reply(d.countryCmd(r.Arg))
	case "range":
		reply(d.rangeCmd(r.Arg))
	case "lookup":
		reply(d.lookupCmd(r.Arg))
	case "adapter":
		reply(d.adapterCmd(r.Arg))
	case "history":
		reply(d.historyCmd(r.Arg))
	case "restart":
		reply(d.restart())
	case "start":
		reply(d.start())
	case "stop":
		if d.standby {
			res.Text = "Protection is already off."
		} else {
			reply("Protection stopped. All filters of the kill switch removed; the program stays in the tray.", d.shutdown(true))
		}
	case "quit":
		reply("Closed.", d.shutdown(false))
	case "handover":
		d.handover()
	default:
		fail(errors.New("unknown command"))
	}
	res.State = int(d.eng.State())
	return res
}

// serve answers the console panel.
func (d *daemon) serve() {
	buf := make([]byte, 4096)
	for {
		n := int(C.sys_pipe_next((*C.char)(unsafe.Pointer(&buf[0])), C.int(len(buf))))
		if n < 0 {
			continue
		}
		var r request
		res := response{Text: "bad request"}
		if json.Unmarshal(buf[:n], &r) == nil {
			res = d.handle(r)
		}
		out, _ := json.Marshal(res)
		C.sys_pipe_reply((*C.char)(unsafe.Pointer(&out[0])), C.int(len(out)))
	}
}

//export goTrayCommand
func goTrayCommand(cmd C.int) {
	d := running
	switch cmd {
	case C.TRAY_ENDING: // synchronous: Windows ends the program after this
		d.ending.Store(true)
		d.closeSites(true)
		return
	case C.TRAY_NOT_ENDING:
		d.ending.Store(false)
		return
	case C.TRAY_SUSPEND: // synchronous: close before the machine sleeps
		if !d.standby {
			d.eng.NetworkChange("the computer is going to sleep")
		}
		return
	case C.TRAY_RESUME:
		if !d.standby {
			d.eng.NetworkChange("the computer woke up")
			d.trip.Reset()
		}
		return
	}
	go func() {
		tell := func(r response) {
			if !r.OK {
				msgBox(r.Text, appName, false)
			}
		}
		switch cmd {
		case C.TRAY_WINDOW:
			d.openWindow()
		case C.TRAY_PANEL:
			d.openPanel()
		case C.TRAY_UPDATES:
			text, err := d.checkUpdate()
			if err != nil {
				text = err.Error()
			}
			trayBalloon("Updates", text, err != nil)
		case C.TRAY_SITE:
			openURL(siteURL)
		case C.TRAY_CHECK:
			d.handle(request{Cmd: "check"})
			st, _, ip := d.eng.Summary()
			trayBalloon("Status", fmt.Sprintf("%s %s", st, ip), false)
		case C.TRAY_BLOCK:
			d.eng.ManualBlock()
		case C.TRAY_APPROVE:
			r := d.handle(request{Cmd: "prepare"})
			if !r.OK {
				tell(r)
				return
			}
			if msgBox("Current public addresses:\n\n"+r.Text+"\nApprove them and reconnect?", "Approve address", true) {
				tell(d.handle(request{Cmd: "approve", Arg: strconv.Itoa(r.ID)}))
			}
		case C.TRAY_START:
			tell(d.handle(request{Cmd: "start"}))
		case C.TRAY_STOP:
			if msgBox(turnOffText, appName, true) {
				tell(d.handle(request{Cmd: "stop"}))
			}
		case C.TRAY_EXIT:
			text := "Exit AnyVPN Kill Switch?"
			if !d.standby {
				text += "\nProtection is turned off: nothing stops the Internet when your address changes."
			}
			if c := d.snap.Load(); len(c.Guard)+len(c.Sites) > 0 {
				text += "\nProtected programs and sites stay blocked until AnyVPN Kill Switch is protecting again."
			}
			if msgBox(text, appName, true) {
				tell(d.handle(request{Cmd: "quit"}))
			}
		case C.TRAY_AUTOSTART:
			arg := "on"
			if d.autostart.Load() {
				arg = "off"
			} else if !protectedFolder(d.exe) && !msgBox(unsafeFolderText, appName, true) {
				return
			}
			tell(d.handle(request{Cmd: "autostart", Arg: arg}))
		}
	}()
}

const turnOffText = "Turn protection off?\n\nFrom then on nothing stops the Internet when your address changes.\n" +
	"The program stays in the tray (grey icon), and protected programs and sites are blocked until protection is on again."

const unsafeFolderText = "This copy is not installed under Program Files, so other programs could replace it, " +
	"and it would then start with Administrator rights.\n\nInstalling it with the setup program is safer. Start it with Windows anyway?"
