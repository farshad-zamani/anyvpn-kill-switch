package main

/*
#include "native.h"
*/
import "C"

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"anyvpn/internal/config"
	"anyvpn/internal/detect"
	"anyvpn/internal/engine"
	"anyvpn/internal/geo"
	"anyvpn/internal/guard"
	"anyvpn/internal/history"
	"anyvpn/internal/policy"
)

const appName = "AnyVPN Kill Switch"

func userAgent() string { return "anyvpn-killswitch/" + version }

// udpHealth remembers whether the UDP check is currently answering.
type udpHealth struct {
	mu  sync.Mutex
	ok  time.Time
	rtt time.Duration
	err string
}

func (u *udpHealth) record(rtt time.Duration, err error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if err != nil {
		u.err = err.Error()
		return
	}
	u.ok, u.rtt, u.err = time.Now(), rtt, ""
}

func (u *udpHealth) healthy() bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	return time.Since(u.ok) < 5*time.Second
}

type daemon struct {
	exe, dir, ini string
	cfg           config.Config // changed only while holding opMu
	warns         []string
	fw            *winFirewall
	db            *geo.DB
	eng           *engine.Engine
	prober        *detect.Prober
	trip          *detect.Tripwire
	events        chan engine.Event
	udp           udpHealth
	hist          *history.Store
	upd           updater
	snap          atomic.Pointer[config.Config] // read-only copy of cfg for the window
	trapped       atomic.Bool                   // the VPN here is not allowed: it cannot reconnect while blocked

	// settings that never change while running, safe to read without opMu
	interval time.Duration
	maxAge   time.Duration
	stun     []string // empty when the UDP check is off
	popupOn  bool
	tripOn   bool

	opMu       sync.Mutex // serialises survey / approve / settings / stop
	pend       pending
	popupUp    atomic.Bool
	popupAfter atomic.Int64 // Unix nanoseconds: no question before then
	beat       atomic.Uint64
	kick       atomic.Bool
	logMu      sync.Mutex
	quit       atomic.Bool

	standby   bool        // protection off, waiting in the tray; set before use
	autostart atomic.Bool // the startup task exists
	watcher   guard.Watcher
	asking    atomic.Bool // a question about a protected program is on screen
	slowPopup atomic.Bool // just started: the VPN may take a while to connect
	memMu     sync.Mutex
	memLast   []byte
	sites     siteWatch
	ending    atomic.Bool              // Windows is shutting down
	watched   atomic.Pointer[[]string] // watched network adapters that are enabled now
}

var running *daemon

func (d *daemon) logf(format string, a ...any) {
	d.logMu.Lock()
	defer d.logMu.Unlock()
	path := filepath.Join(d.dir, "anyvpn.log")
	if st, err := os.Stat(path); err == nil && st.Size() > 2<<20 {
		os.Rename(path, path+".old")
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	defer f.Close()
	fmt.Fprintf(f, "%s  %s\r\n", time.Now().Format("2006-01-02 15:04:05.000"), fmt.Sprintf(format, a...))
}

func fatal(text string) {
	msgBox(text, appName, false)
	os.Exit(1)
}

func (d *daemon) options() engine.Options {
	return engine.Options{
		Rules:               d.cfg.Rules(),
		MaxUnverified:       d.cfg.MaxUnverified,
		MaxUnverifiedTunnel: d.cfg.MaxUnverifiedTunnel,
		MaxSilence:          d.cfg.MaxSilence,
		AutoResume:          d.cfg.AutoResume,
	}
}

// runDaemon runs the protection program, or with mode.standby only the tray icon
// and the blocks of the protected programs.
func runDaemon(mode startMode) {
	if mode.after != 0 {
		C.sys_wait_process(C.uint32_t(mode.after), 20000)
	}
	if C.sys_single_instance() == 0 {
		return
	}
	exe, err := os.Executable()
	if err != nil {
		fatal(err.Error())
	}
	d := &daemon{exe: exe, dir: filepath.Dir(exe), events: make(chan engine.Event, 256)}
	d.ini = filepath.Join(d.dir, "anyvpn.ini")
	running = d
	os.Remove(exe + ".old") // left by an update
	d.cfg, d.warns = config.Load(d.ini)
	d.logf("---- start %s ----", version)
	if f, err := os.OpenFile(filepath.Join(d.dir, "anyvpn-crash.log"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); err == nil {
		debug.SetCrashOutput(f, debug.CrashOptions{})
		f.Close()
	}
	if d.db, err = geo.Load(); err != nil {
		d.warns = append(d.warns, "location database could not be loaded; countries are known only from services: "+err.Error())
	}
	for _, cc := range d.cfg.BlockCountry {
		if d.db != nil && !d.db.Known(cc) {
			d.warns = append(d.warns, "block_country "+cc+" matches no address; check the code")
		}
	}
	for _, cc := range d.cfg.AllowCountry {
		if d.db != nil && !d.db.Known(cc) {
			d.warns = append(d.warns, "allow_country "+cc+" matches no address; check the code")
		}
	}
	for _, w := range d.warns {
		d.logf("config: %s", w)
	}
	d.interval, d.maxAge, d.popupOn = d.cfg.Interval, d.cfg.MaxUnverified, d.cfg.Popup
	d.tripOn = d.cfg.Tripwire
	if d.cfg.UDPCheck {
		d.stun = d.cfg.STUNServers
	}
	d.publishConfig()
	if d.hist, err = history.Open(filepath.Join(d.dir, "anyvpn-history.json")); err != nil {
		d.logf("address history could not be read and starts empty: %v", err)
	}
	// not waited for: at boot the gate must close first
	go func() {
		d.autostart.Store(autostartEnabled())
		setInstalledVersion(d.dir)
	}()

	leftover := C.wf_leftover() != 0
	if mode.standby && !leftover { // never idle while the Internet is blocked
		d.runStandby()
		return
	}
	memory := d.loadMemory()
	// Once the user has accepted an address, a new one is never taken on its own:
	// protection opens on an accepted address, or after “Approve address”.
	known := len(memory.Approved) > 0 || len(d.cfg.TrustRanges) > 0 || len(d.cfg.AllowCountry) > 0 || len(d.hist.List()) > 0
	resume := leftover || mode.boot || known
	if err := wfErr(C.wf_init(wstr(exe))); err != nil {
		fatal("The Windows firewall could not be initialised. Check that the Base Filtering Engine service is running and that you are an Administrator.\n" + err.Error())
	}
	d.fw = &winFirewall{mode: d.cfg.LockAdapter, allowLan: d.cfg.AllowLAN, log: d.logf}
	if err := d.fw.SetAllow(d.cfg.Allow); err != nil {
		fatal("The firewall filters could not be installed:\n" + err.Error())
	}
	if C.sys_pipe_listen() == 0 {
		fatal("The control channel for the panel could not be created.")
	}

	d.prober = detect.NewProber(d.cfg.Services4, d.cfg.Services6, userAgent())
	d.prober.Servers = dnsServers
	d.applyProxy()
	d.eng = engine.New(d.fw, d.db, d.options(), func(ev engine.Event) {
		select {
		case d.events <- ev:
		default:
		}
	}, time.Now)
	d.eng.OnAccept = func(ip netip.Addr, loc policy.Location) {
		d.hist.Record(ip, loc.Effective(), loc.ASN, loc.Org, time.Now())
	}
	d.trip = &detect.Tripwire{
		Targets: d.cfg.Sentinels,
		Beat:    d.cfg.Beat,
		Agent:   userAgent(),
		Dial: func(ctx context.Context, addr string) (net.Conn, error) {
			return d.prober.DialTCP(ctx, "4", addr)
		},
		OnPulse: d.eng.Pulse,
		OnBreak: func(reason string) {
			if !d.eng.Suspect("tripwire: " + reason) {
				d.logf("tripwire: %s; checking the address at once", reason)
				d.kick.Store(true)
			}
		},
	}
	switch {
	case leftover:
	case mode.boot:
		// started with Windows: closed from the first moment
		d.slowPopup.Store(true)
		d.eng.CloseWhileLearning("started with Windows: waiting for an accepted address")
	case known:
		d.eng.CloseWhileLearning("protection turned on: waiting for an accepted address")
	case len(d.cfg.BlockCountry) > 0 || len(d.cfg.BlockRanges) > 0:
		// With blocked countries or ranges nothing may pass before the address is known.
		d.eng.CloseWhileLearning("checking the address before opening the Internet")
	}

	// after the gate: writing filters can wait for other programs' firewall work
	if err := d.fw.SetGuard(d.cfg.Guard); err != nil {
		d.logf("blocking the protected programs: %v", err)
		d.warns = append(d.warns, "the protected programs could not be blocked yet: "+err.Error())
	}

	C.net_watch_start()
	go d.handleEvents()
	go d.watchNetwork()
	go d.watchProxy()
	go d.serve()

	trayUp := make(chan struct{})
	go func() {
		// wait until the tray window exists before anything wants to show a message
		time.Sleep(500 * time.Millisecond)
		close(trayUp)
		if len(d.warns) > 0 {
			// a mistyped setting must not go unnoticed
			trayBalloon("Check your settings", d.warns[0]+" (see: status)", true)
		}
		if resume {
			reason := "protection turned on"
			switch {
			case mode.updated || mode.after != 0 && leftover:
				reason = "restarted after an update"
			case leftover:
				reason = "the previous session ended without being stopped"
			case mode.boot:
				reason = "started with Windows"
			}
			if !d.eng.Restore(memory, d.prober.Proxy() != nil, reason+"; waiting for an accepted address") {
				d.eng.StartBlocked(reason + "; approve your address")
			}
		}
		if d.cfg.Tripwire {
			d.trip.Start(context.Background())
		}
		go d.probeLoop()
		go d.udpLoop()
		go d.tickLoop()
		go d.watchdog()
		go d.saveHistory()
		go d.guardLoop()
		go d.siteLoop()
		go d.watchAdapters()
		if d.cfg.UpdateCheck {
			go d.updateLoop()
		}
	}()

	runtime.LockOSThread()
	if C.tray_run() == 0 {
		// no tray (for example no desktop yet): never run invisibly with the network locked
		<-trayUp
		d.logf("tray could not be created")
		C.wf_remove_all()
		fatal("The tray icon could not be created. The program has closed.")
	}
	if !d.quit.Load() {
		d.logf("tray closed unexpectedly; leaving the network blocked")
		d.eng.ManualBlock()
	}
}

// publishConfig makes the current settings visible to the window.
func (d *daemon) publishConfig() {
	c := d.cfg
	d.snap.Store(&c) // change() never edits slices in place
}

func (d *daemon) saveHistory() {
	for range time.Tick(5 * time.Second) {
		if err := d.hist.Flush(); err != nil {
			d.logf("saving the address history: %v", err)
		}
		if !d.quit.Load() {
			d.saveMemory(false)
		}
	}
}

func (d *daemon) applyProxy() string {
	on, server, pac := systemProxy()
	if on {
		d.prober.SetProxy(detect.ProxyURL(server))
	} else {
		d.prober.SetProxy(nil)
	}
	return fmt.Sprintf("%v|%s|%s", on, server, pac)
}

func (d *daemon) watchProxy() {
	last := d.applyProxy()
	for range time.Tick(300 * time.Millisecond) {
		on, server, pac := systemProxy()
		if now := fmt.Sprintf("%v|%s|%s", on, server, pac); now != last {
			d.logf("system proxy changed: %s -> %s", last, now)
			d.eng.ProxyChange()
			last = d.applyProxy()
		}
	}
}

func (d *daemon) watchNetwork() {
	last, _ := netFingerprint()
	for {
		C.net_wait(500) // wakes at once on a Windows notification, otherwise polls
		now, ok := netFingerprint()
		if !ok {
			d.eng.NetworkChange("network state cannot be read")
			time.Sleep(500 * time.Millisecond)
			continue
		}
		if now == last {
			continue
		}
		moved := detect.PathSignature(now) != detect.PathSignature(last)
		last = now
		if moved {
			d.logf("the Internet path changed")
			d.eng.NetworkChange("the Internet path changed (adapter, address or default route)")
			d.trip.Reset()
		} else {
			d.kick.Store(true) // unrelated change: check the address at once, without interrupting
		}
	}
}

func host(service string) string {
	if u, err := url.Parse(service); err == nil && u.Host != "" {
		return u.Host
	}
	return service
}

// probeLoop runs the authoritative HTTPS address checks.
func (d *daemon) probeLoop() {
	inflight := map[policy.Channel]*atomic.Int32{}
	for _, c := range policy.Channels {
		inflight[c] = &atomic.Int32{}
	}
	var lastRound, lastLearn, lastWall time.Time
	var lastFailKick atomic.Int64
	var lastEpoch uint64
	for range time.Tick(50 * time.Millisecond) {
		now := time.Now().Round(0) // wall clock, to notice sleep or clock jumps
		if !lastWall.IsZero() && now.Sub(lastWall) > 5*time.Second {
			d.eng.NetworkChange("the computer was suspended or stalled")
			d.trip.Reset()
		}
		lastWall = now

		st, epoch := d.eng.State(), d.eng.Epoch()
		if st == engine.Learning {
			if time.Since(lastLearn) > 2*time.Second && d.opMu.TryLock() {
				d.learn()
				d.opMu.Unlock()
				lastLearn = time.Now()
				lastWall = time.Now().Round(0)
			}
			continue
		}
		every := d.interval
		hurry := false
		switch st {
		case engine.Armed:
			// While the UDP check watches the address every second, full checks may
			// be rarer, as long as a few still fit into max_unverified.
			if d.udp.healthy() && 5*d.interval <= d.maxAge {
				every *= 2
			}
			// The last proof is getting old: ask more often, and two services at
			// once, so that one slow answer does not close the Internet.
			if hurry = d.eng.Hurry(); hurry {
				every = min(every, 700*time.Millisecond)
			}
		case engine.Paused:
			every = 700 * time.Millisecond
		case engine.Blocked:
			every = time.Second
		}
		if d.kick.Swap(false) {
			every = 0
		}
		if time.Since(lastRound) < every && epoch == lastEpoch {
			continue
		}
		if time.Since(lastRound) < 250*time.Millisecond {
			if every == 0 {
				d.kick.Store(true)
			}
			continue
		}
		fresh := epoch != lastEpoch
		lastRound, lastEpoch = time.Now(), epoch
		for _, c := range d.eng.Watched() {
			if c == policy.Proxy && d.prober.Proxy() == nil {
				continue
			}
			n := 1
			switch {
			case st == engine.Paused && fresh:
				n = 3
			case st == engine.Paused, hurry:
				n = 2
			}
			for i := 0; i < n && inflight[c].Load() < 6; i++ {
				svc := d.prober.Next(c)
				inflight[c].Add(1)
				go func(c policy.Channel, svc string, epoch uint64) {
					defer inflight[c].Add(-1)
					r, err := d.prober.Query(context.Background(), c, svc)
					if err != nil {
						// a failed check while open is worth an early second opinion
						if st == engine.Armed && time.Now().UnixMilli()-lastFailKick.Load() > 1000 {
							lastFailKick.Store(time.Now().UnixMilli())
							d.kick.Store(true)
						}
						return
					}
					d.eng.Observe(engine.Observation{Channel: c, IP: r.IP, Country: r.Country, Source: host(svc)}, epoch)
				}(c, svc, epoch)
			}
		}
	}
}

// udpLoop runs the fast STUN check.
func (d *daemon) udpLoop() {
	servers := d.stun
	if len(servers) == 0 {
		return
	}
	var inflight atomic.Int32
	for n := 0; ; n++ {
		wait := time.Second
		if st := d.eng.State(); st == engine.Paused || st == engine.Blocked {
			wait = 700 * time.Millisecond
		}
		time.Sleep(wait)
		if inflight.Load() >= 3 {
			continue
		}
		server, epoch := servers[n%len(servers)], d.eng.Epoch()
		inflight.Add(1)
		go func() {
			defer inflight.Add(-1)
			ctx, cancel := context.WithTimeout(context.Background(), 2500*time.Millisecond)
			defer cancel()
			start := time.Now()
			a, err := d.prober.STUN(ctx, server)
			d.udp.record(time.Since(start), err)
			if err == nil {
				d.eng.Pulse()
				d.eng.Observe(engine.Observation{Channel: policy.UDP, IP: a, Source: server}, epoch)
			}
		}()
	}
}

// survey collects the current addresses; epoch tells whether they are still valid.
func (d *daemon) survey() (policy.Candidate, map[netip.Addr]string, uint64) {
	epoch := d.eng.Epoch()
	ctx, cancel := context.WithTimeout(context.Background(), detect.Timeout+time.Second)
	defer cancel()

	var mu sync.Mutex
	var udp []engine.Observation
	var wg sync.WaitGroup
	for _, s := range d.stun {
		wg.Add(1)
		go func(s string) {
			defer wg.Done()
			c, stop := context.WithTimeout(ctx, 2500*time.Millisecond)
			defer stop()
			if a, err := d.prober.STUN(c, s); err == nil {
				mu.Lock()
				udp = append(udp, engine.Observation{Channel: policy.UDP, IP: a, Source: s})
				mu.Unlock()
			}
		}(s)
	}
	samples := d.prober.Survey(ctx)
	wg.Wait()

	var all []engine.Observation
	for _, s := range samples {
		all = append(all, engine.Observation{Channel: s.Channel, IP: s.IP, Country: s.Country, Source: host(s.Service)})
	}
	// answers that carry a country first, so every later one is judged with it
	slices.SortStableFunc(all, func(a, b engine.Observation) int { return len(b.Country) - len(a.Country) })
	all = append(all, udp...)

	cand := policy.Candidate{}
	countries := map[netip.Addr]string{}
	for _, o := range all {
		if o.Country != "" {
			countries[o.IP] = o.Country
		}
		if !slices.Contains(cand[o.Channel], o.IP) {
			cand[o.Channel] = append(cand[o.Channel], o.IP)
		}
		d.eng.Observe(o, epoch)
	}
	for c := range cand {
		slices.SortFunc(cand[c], netip.Addr.Compare)
	}
	return cand, countries, epoch
}

func direct(c policy.Candidate) bool { return len(c[policy.IPv4]) > 0 || len(c[policy.IPv6]) > 0 }

// usable removes IPv6 addresses that may not be used when IPv4 is fine (IPv6
// then simply stays blocked). Any other forbidden address is returned as an error.
func (d *daemon) usable(cand policy.Candidate) error {
	for _, c := range policy.Channels {
		for _, ip := range cand[c] {
			reason, bad := d.eng.Forbidden(ip)
			if !bad {
				continue
			}
			if c == policy.IPv6 && len(cand[policy.IPv4]) > 0 {
				d.logf("IPv6 stays blocked: %s", reason)
				delete(cand, policy.IPv6)
				break
			}
			return fmt.Errorf("%s %s", c, reason)
		}
	}
	return nil
}

// learn performs the very first lock, using the address in use right now. It
// runs only while the user has never accepted an address.
func (d *daemon) learn() {
	cand, countries, epoch := d.survey()
	if !direct(cand) || d.eng.State() != engine.Learning {
		return
	}
	if d.usable(cand) != nil {
		return // the gate is already closed; keep waiting for an acceptable address
	}
	if err := d.eng.Lock(cand, countries, epoch, d.prober.Proxy() != nil, true); err != nil {
		d.logf("first lock: %v", err)
		if strings.HasPrefix(err.Error(), "refused") {
			d.eng.StartBlocked(err.Error())
		}
	}
}

func (d *daemon) tickLoop() {
	n := 0
	var waitingSince time.Time
	for range time.Tick(100 * time.Millisecond) {
		d.eng.Tick()
		d.beat.Add(1)
		n++
		if n%20 == 0 && !d.quit.Load() {
			d.fw.Repair()
		}
		if n%20 == 0 {
			st := d.eng.State()
			if st != engine.Learning && !d.quit.Load() && C.wf_verify() == 0 {
				d.logf("block filters were missing and have been restored")
				d.eng.NetworkChange("firewall filters were changed by another program")
			}
		}
		if n%50 == 1 {
			d.trapped.Store(d.fw.VPNNotAllowed())
		}
		if n%5 != 0 {
			continue
		}
		d.updateTray()
		st, closed, _ := d.eng.Summary()
		switch {
		case st != engine.Learning || !closed:
			waitingSince = time.Time{}
		case waitingSince.IsZero():
			waitingSince = time.Now()
		case waitingSince.Unix() > 0 && time.Since(waitingSince) > 15*time.Second:
			waitingSince = time.Unix(0, 0) // say it once
			trayBalloon("Internet is closed", "No acceptable address yet. If your VPN runs on this PC, allow it with the VPN program button.", true)
		}
	}
}

// watchdog ends the process if it freezes; Windows then removes the gate (fail closed).
func (d *daemon) watchdog() {
	var last uint64
	stuck := 0
	for range time.Tick(5 * time.Second) {
		if b := d.beat.Load(); b == last {
			stuck++
		} else {
			last, stuck = b, 0
		}
		if stuck >= 4 && !d.quit.Load() {
			d.logf("watchdog: program frozen, exiting so that the network closes")
			os.Exit(2)
		}
	}
}

func (d *daemon) updateTray() {
	flags := C.int(0)
	if d.autostart.Load() {
		flags |= C.TRAY_WITH_WINDOWS
	}
	if d.standby {
		C.tray_set(0, flags|C.TRAY_OFF, wstr(appName+": protection is off"))
		return
	}
	st, closed, ip := d.eng.Summary()
	icon := int(st)
	var text string
	switch st {
	case engine.Learning:
		text = "not protected yet - reading the address"
		if closed {
			text, icon = "Internet closed - waiting for an acceptable address", int(engine.Blocked)
		}
	case engine.Armed:
		text = "protected - " + ip
	case engine.Paused:
		text = "paused - checking the address"
	case engine.Blocked:
		text = "Internet BLOCKED " + ip
	}
	C.tray_set(C.int(icon), flags, wstr(appName+": "+text))
}

var eventNames = [...]string{"locked", "blocked", "paused", "stuck", "resumed", "proxy-locked", "error", "warning", "note"}

func (d *daemon) handleEvents() {
	var announce bool
	for ev := range d.events {
		d.logf("%s: %s", eventNames[ev.Kind], ev.Text)
		d.updateTray()
		if !d.quit.Load() {
			d.saveMemory(false)
		}
		switch ev.Kind {
		case engine.EvLocked:
			announce = false
			trayBalloon("Protection is on", "Locked: "+ev.Text, false)
			if _, _, pac := systemProxy(); pac != "" {
				trayBalloon("Note", "A proxy script (PAC) is active; the address it uses is not checked.", true)
			}
		case engine.EvBlocked:
			announce = true
			trayBalloon("Internet blocked", ev.Text, true)
			d.popup()
		case engine.EvStuck:
			announce = true
			text := "The address cannot be confirmed; still trying. If your VPN runs on this PC, allow it with the VPN program button."
			if strings.HasPrefix(d.fw.LockStatus(), "ON") {
				text = "The address cannot be confirmed; still trying. If this began with the adapter lock, type: adapter off"
			}
			trayBalloon("Internet paused", text, true)
		case engine.EvResumed:
			if announce {
				announce = false
				trayBalloon("Internet is open again", "The address was verified.", false)
			}
		case engine.EvLearnedProxy:
			trayBalloon("Proxy address locked", ev.Text, false)
		case engine.EvWarning:
			trayBalloon("Warning", ev.Text, true)
		case engine.EvError:
			trayBalloon("Firewall error", ev.Text, true)
		}
	}
}

// popupQuiet is how long the question is not asked again after the user said no.
const popupQuiet = 10 * time.Minute

// popup asks to open the window, but only if the block lasts, nobody has the
// window open already, and someone is at the computer to answer.
func (d *daemon) popup() {
	if !d.popupOn || time.Now().UnixNano() < d.popupAfter.Load() || !d.popupUp.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer d.popupUp.Store(false)
		wait := 6 * time.Second // short interruptions end by themselves
		if d.slowPopup.Swap(false) {
			wait = time.Minute
		}
		time.Sleep(wait)
		blocked := func() bool {
			st, closed, _ := d.eng.Summary()
			return closed && st != engine.Paused && !d.quit.Load()
		}
		// A question that waited for hours would be out of date: wait for the person.
		for blocked() && userAway() && !windowOpen(false) {
			time.Sleep(time.Second)
		}
		if !blocked() || windowOpen(true) { // the window shows it already
			return
		}
		text := "The Internet is blocked.\n\n" + d.eng.Snapshot().Reason + "\n\nOpen the window?"
		stale := func() bool { return !blocked() || windowOpen(false) }
		switch {
		case askUntil(text, appName+" warning", stale):
			d.openWindow()
		case !stale(): // the user said no
			d.popupAfter.Store(time.Now().Add(popupQuiet).UnixNano())
		}
	}()
}

func (d *daemon) openPanel() {
	if err := spawn(`"`+d.exe+`" panel`, true); err != nil {
		d.logf("open panel: %v", err)
	}
}

func (d *daemon) openWindow() {
	if err := spawn(`"`+d.exe+`" ui`, false); err != nil {
		d.logf("open window: %v", err)
	}
}

func (d *daemon) selfTest() string {
	// A service addressed by IP is the honest test: DNS is closed while blocked,
	// so a name would fail even if the traffic itself could get out.
	svc := d.cfg.Services4[0]
	for _, s := range d.cfg.Services4 {
		if _, err := netip.ParseAddr(host(s)); err == nil {
			svc = s
			break
		}
	}
	curl := filepath.Join(os.Getenv("SystemRoot"), "System32", "curl.exe")
	run := func() error {
		cmd := exec.Command(curl, "-4", "-s", "-o", "NUL", "--noproxy", "*", "--max-time", "6", svc)
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
		return cmd.Run()
	}
	if d.eng.State() != engine.Armed {
		return "The test needs the PROTECTED state."
	}
	if slices.ContainsFunc(d.cfg.Allow, func(a string) bool { return strings.EqualFold(a, curl) }) {
		return "curl.exe is in the allow list; remove it to run the test."
	}
	if err := run(); err != nil {
		return fmt.Sprintf("INCONCLUSIVE: another program (curl) cannot reach %s even while open (%v).", svc, err)
	}
	if !d.eng.Hold("self test", 15*time.Second) {
		return "The state changed; try again."
	}
	err := run()
	d.eng.Release()
	if err == nil {
		return "FAILED: another program reached the Internet while blocked. Do not rely on this tool on this system."
	}
	return "PASSED: another program could reach the Internet while open and could not while blocked.\nThe connection reopens in a few seconds."
}
