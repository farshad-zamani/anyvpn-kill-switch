package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"anyvpn/internal/config"
	"anyvpn/internal/detect"
	"anyvpn/internal/engine"
	"anyvpn/internal/geo"
	"anyvpn/internal/history"
	"anyvpn/internal/policy"
)

const appName = "AnyVPN Kill Switch"

// Dirs are where the program keeps its files.
type Dirs struct {
	Config string // anyvpn.ini
	State  string // accepted addresses, history, log; survives restarts
	Run    string // control socket and markers; emptied when the computer starts
	Log    string // log file
}

// Files in those directories.
const (
	iniFile     = "anyvpn.ini"
	memoryFile  = "state.json"
	historyFile = "history.json"
	serversFile = "servers.json"
	siteFile    = "sites.json"
	markOn      = "protected" // protection is on: resume it after a restart
	markOff     = "off"       // the user turned protection off: not again until reboot
)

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

// session is the program while protection is on, or while it is off (standby:
// an engine without a firewall, so that addresses can still be looked up).
type session struct {
	on     bool
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
	eng    *engine.Engine
	prober *detect.Prober
	trip   *detect.Tripwire
	events chan engine.Event

	udp     udpHealth
	kick    atomic.Bool
	trapped atomic.Bool // the VPN here cannot reconnect while blocked

	fwMu     sync.Mutex // Maintain against removing the rules
	stopping bool       // under fwMu

	interval, maxAge time.Duration
	stun             []string
	tripOn           bool
}

func (s *session) loop(f func()) {
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		f()
	}()
}

// sleep waits for d, and reports false when the session has ended.
func (s *session) sleep(d time.Duration) bool {
	select {
	case <-s.ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}

// Daemon is the protection program.
type Daemon struct {
	p       Platform
	dirs    Dirs
	version string
	db      *geo.DB
	hist    *history.Store

	opMu  sync.Mutex    // one command at a time; changes of cfg and of the session
	cfg   config.Config // changed only while holding opMu
	warns []string
	snap  atomic.Pointer[config.Config]
	cur   atomic.Pointer[session]
	pend  pending // under opMu

	memMu   sync.Mutex
	memLast []byte
	logMu   sync.Mutex
	echo    io.Writer // also given every log line (the system's journal)

	servers serverList
	sites   siteWatch
	upd     updater
	closed  atomic.Bool

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// New reads the settings. Start runs the program.
func New(p Platform, dirs Dirs, version string) (*Daemon, error) {
	// the history of addresses is for root only
	for dir, mode := range map[string]os.FileMode{dirs.Config: 0o755, dirs.State: 0o700, dirs.Run: 0o755} {
		if err := os.MkdirAll(dir, mode); err != nil {
			return nil, err
		}
	}
	d := &Daemon{p: p, dirs: dirs, version: version}
	d.ctx, d.cancel = context.WithCancel(context.Background())
	d.cfg, d.warns = config.Load(filepath.Join(dirs.Config, iniFile))
	db, err := geo.Load()
	if err != nil {
		d.warns = append(d.warns, "location database could not be loaded; countries are known only from services: "+err.Error())
	}
	d.db = db
	for _, cc := range append(slices.Clone(d.cfg.BlockCountry), d.cfg.AllowCountry...) {
		if d.db != nil && !d.db.Known(cc) {
			d.warns = append(d.warns, "country "+cc+" matches no address; check the code")
		}
	}
	if len(d.cfg.Allow) > 0 {
		d.warns = append(d.warns, "'allow' lines (programs) work on Windows only; here use vpn_server")
	}
	if len(d.cfg.Guard) > 0 {
		d.warns = append(d.warns, "'guard' lines (protected programs) work on Windows only")
	}
	d.publish()
	if d.hist, err = history.Open(filepath.Join(dirs.State, historyFile)); err != nil {
		d.logf("address history could not be read and starts empty: %v", err)
	}
	d.servers.load(filepath.Join(dirs.State, serversFile))
	return d, nil
}

// Echo also writes every log line to w.
func (d *Daemon) Echo(w io.Writer) { d.echo = w }

// Logf writes a line to the program's log.
func (d *Daemon) Logf(format string, a ...any) { d.logf(format, a...) }

// UIPort is the configured port of the web window.
func (d *Daemon) UIPort() int { return d.snap.Load().UIPort }

func (d *Daemon) publish() {
	c := d.cfg
	d.snap.Store(&c) // change() never edits slices in place
}

func (d *Daemon) logf(format string, a ...any) {
	d.logMu.Lock()
	defer d.logMu.Unlock()
	line := fmt.Sprintf(format, a...)
	if d.echo != nil {
		fmt.Fprintln(d.echo, line)
	}
	if d.dirs.Log == "" {
		return
	}
	if st, err := os.Stat(d.dirs.Log); err == nil && st.Size() > 2<<20 {
		os.Rename(d.dirs.Log, d.dirs.Log+".old")
	}
	f, err := os.OpenFile(d.dirs.Log, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	fmt.Fprintf(f, "%s  %s\n", time.Now().Format("2006-01-02 15:04:05.000"), line)
}

func (d *Daemon) marker(name string) string { return filepath.Join(d.dirs.Run, name) }

func (d *Daemon) mark(name string, on bool) {
	if !on {
		os.Remove(d.marker(name))
		return
	}
	if err := os.WriteFile(d.marker(name), nil, 0o600); err != nil {
		d.logf("%v", err)
	}
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// Start turns protection on if it was on before, or if it is to start with the
// system; otherwise it waits with protection off.
func (d *Daemon) Start() {
	d.logf("---- start %s ----", d.version)
	for _, w := range d.warns {
		d.logf("config: %s", w)
	}
	d.opMu.Lock()
	defer d.opMu.Unlock()
	leftover := d.p.Leftover()
	switch {
	case leftover || fileExists(d.marker(markOn)):
		d.turnOn("the previous session ended without being stopped", true, false)
	case fileExists(d.marker(markOff)):
		d.standby()
	case d.cfg.Autostart:
		d.turnOn("started with the system", true, true)
	default:
		d.standby()
	}
	d.wg.Add(2)
	go d.saveLoop()
	go d.siteLoop()
	if d.cfg.UpdateCheck {
		d.wg.Add(1)
		go d.updateLoop()
	}
}

// Close ends the program. A protected computer stays closed: the rules remain
// in place until the next start or until protection is turned off.
func (d *Daemon) Close() {
	if d.closed.Swap(true) {
		return
	}
	d.cancel()
	d.opMu.Lock()
	defer d.opMu.Unlock()
	if s := d.cur.Load(); s != nil {
		if s.on {
			d.saveMemory(false)
			s.eng.SetStopped(true)
			s.fwMu.Lock()
			s.stopping = true
			if err := d.p.Close(); err != nil {
				d.logf("closing the gate: %v", err)
			}
			s.fwMu.Unlock()
			d.logf("ending while protected: the Internet stays closed until the program runs again")
		}
		s.cancel()
		s.wg.Wait()
	}
	d.wg.Wait()
	d.suspendSites()
	d.hist.Flush()
}

func (d *Daemon) newProber(cfg *config.Config) *detect.Prober {
	p := detect.NewProber(cfg.Services4, cfg.Services6, "anyvpn-killswitch/"+d.version)
	p.Servers = d.p.Resolvers
	p.Control = d.p.Control
	return p
}

func options(c *config.Config) engine.Options {
	return engine.Options{
		Rules:               c.Rules(),
		MaxUnverified:       c.MaxUnverified,
		MaxUnverifiedTunnel: c.MaxUnverifiedTunnel,
		MaxSilence:          c.MaxSilence,
		AutoResume:          c.AutoResume,
	}
}

// standby makes the program of protection off the current one. The caller holds opMu.
func (d *Daemon) standby() {
	s := &session{}
	s.ctx, s.cancel = context.WithCancel(d.ctx)
	s.prober = d.newProber(&d.cfg)
	s.eng = engine.New(nopFirewall{}, d.db, options(&d.cfg), func(engine.Event) {}, time.Now)
	d.cur.Store(s)
	d.logf("protection is off")
}

// turnOn starts protecting. resume keeps the Internet closed until an address
// accepted before is seen; boot says the computer has just started. The caller
// holds opMu.
func (d *Daemon) turnOn(reason string, resume, boot bool) {
	cfg := d.snap.Load()
	memory := d.loadMemory()
	leftover := d.p.Leftover()
	// Once the user has accepted an address, a new one is never taken on its own:
	// protection opens on an accepted address, or after an approval.
	if len(memory.Approved) > 0 || len(cfg.TrustRanges) > 0 || len(cfg.AllowCountry) > 0 || len(d.hist.List()) > 0 {
		resume = true
	}

	s := &session{on: true, events: make(chan engine.Event, 256), interval: cfg.Interval, maxAge: cfg.MaxUnverified, tripOn: cfg.Tripwire}
	s.ctx, s.cancel = context.WithCancel(d.ctx)
	if cfg.UDPCheck {
		s.stun = cfg.STUNServers
	}
	s.prober = d.newProber(cfg)
	d.p.SetLockMode(cfg.LockAdapter)
	if err := d.p.Configure(d.settings(cfg)); err != nil {
		d.logf("firewall settings: %v", err)
		d.warns = append(d.warns, "firewall: "+err.Error())
	}
	s.eng = engine.New(d.p, d.db, options(cfg), func(ev engine.Event) {
		select {
		case s.events <- ev:
		default:
		}
	}, time.Now)
	s.eng.OnAccept = func(ip netip.Addr, loc policy.Location) {
		d.hist.Record(ip, loc.Effective(), loc.ASN, loc.Org, time.Now())
	}
	s.trip = &detect.Tripwire{
		Targets: cfg.Sentinels,
		Beat:    cfg.Beat,
		Agent:   "anyvpn-killswitch/" + d.version,
		Dial: func(ctx context.Context, addr string) (net.Conn, error) {
			return s.prober.DialTCP(ctx, "4", addr)
		},
		OnPulse: s.eng.Pulse,
		OnBreak: func(why string) {
			if !s.eng.Suspect("tripwire: " + why) {
				d.logf("tripwire: %s; checking the address at once", why)
				s.kick.Store(true)
			}
		},
	}
	d.cur.Store(s)
	d.mark(markOn, true)
	d.mark(markOff, false)

	switch {
	case leftover:
	case boot:
		s.eng.CloseWhileLearning("started with the system: waiting for an accepted address")
	case resume || len(cfg.BlockCountry) > 0 || len(cfg.BlockRanges) > 0:
		// nothing may pass before the address is known
		s.eng.CloseWhileLearning("checking the address before opening the Internet")
	}
	d.applyProxy(s)
	if resume || leftover {
		why := reason + "; waiting for an accepted address"
		if !s.eng.Restore(memory, s.prober.Proxy() != nil, why) {
			s.eng.StartBlocked(reason + "; approve your address")
		}
	}

	s.loop(func() { d.handleEvents(s) })
	s.loop(func() { d.watchNetwork(s) })
	s.loop(func() { d.watchProxy(s) })
	s.loop(func() { d.tickLoop(s) })
	s.loop(func() { d.probeLoop(s) })
	s.loop(func() { d.udpLoop(s) })
	s.loop(func() { d.serverLoop(s) })
	if s.tripOn {
		s.trip.Start(s.ctx)
	}
	d.logf("protection is on")
}

// turnOff removes every rule of the kill switch. Protected sites stay blocked.
// The caller holds opMu.
func (d *Daemon) turnOff() error {
	s := d.cur.Load()
	if s == nil || !s.on {
		return nil
	}
	d.saveMemory(true)
	s.eng.SetStopped(true) // nothing may rebuild what is about to be removed
	s.fwMu.Lock()
	s.stopping = true
	err := d.p.Remove()
	if err != nil {
		s.stopping = false
	}
	s.fwMu.Unlock()
	if err != nil {
		s.eng.SetStopped(false)
		d.logf("removing the rules: %v", err)
		return err
	}
	s.cancel()
	s.wg.Wait()
	d.mark(markOn, false)
	d.mark(markOff, true)
	d.logf("protection stopped by user")
	d.hist.Flush()
	d.standby()
	return nil
}

func (d *Daemon) loadMemory() engine.Memory {
	var m engine.Memory
	b, err := os.ReadFile(filepath.Join(d.dirs.State, memoryFile))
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
func (d *Daemon) saveMemory(clean bool) {
	s := d.cur.Load()
	if s == nil || !s.on {
		return
	}
	m, ok := s.eng.Memory()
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
func (d *Daemon) forgetRemembered(r policy.Rules, ip netip.Addr) {
	if m := d.loadMemory(); len(m.Approved) > 0 {
		m.Forget(r, ip)
		d.writeMemory(m)
	}
}

func (d *Daemon) writeMemory(m engine.Memory) {
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return
	}
	d.memMu.Lock()
	defer d.memMu.Unlock()
	if bytes.Equal(b, d.memLast) {
		return
	}
	if err := writeFile(filepath.Join(d.dirs.State, memoryFile), b, 0o600); err != nil {
		d.logf("saving the accepted addresses: %v", err)
		return
	}
	d.memLast = b
}

// writeFile writes beside path and renames, so a crash cannot leave half a file.
func writeFile(path string, b []byte, mode os.FileMode) error {
	if err := os.WriteFile(path+".tmp", b, mode); err != nil {
		return err
	}
	return os.Rename(path+".tmp", path)
}

func (d *Daemon) saveLoop() {
	defer d.wg.Done()
	for {
		select {
		case <-d.ctx.Done():
			return
		case <-time.After(5 * time.Second):
		}
		if err := d.hist.Flush(); err != nil {
			d.logf("saving the address history: %v", err)
		}
		d.saveMemory(false)
	}
}

var eventNames = [...]string{"locked", "blocked", "paused", "stuck", "resumed", "proxy-locked", "error", "warning", "note"}

func (d *Daemon) handleEvents(s *session) {
	var announce bool
	var blockedAt atomic.Int64
	for {
		var ev engine.Event
		select {
		case <-s.ctx.Done():
			return
		case ev = <-s.events:
		}
		d.logf("%s: %s", eventNames[ev.Kind], ev.Text)
		d.saveMemory(false)
		switch ev.Kind {
		case engine.EvLocked:
			announce = false
			d.p.Notify("Protection is on", "Locked: "+ev.Text, false)
			if _, pac := d.p.Proxy(); pac != "" {
				d.p.Notify("Note", "A proxy script (PAC) is active; the address it uses is not checked.", true)
			}
		case engine.EvBlocked:
			announce = true
			// short interruptions end by themselves: say it only if it lasts
			at := time.Now().UnixNano()
			blockedAt.Store(at)
			s.loop(func() {
				if !s.sleep(4*time.Second) || blockedAt.Load() != at {
					return
				}
				if st, closed, _ := s.eng.Summary(); closed && st != engine.Paused {
					d.p.Notify("Internet blocked", s.eng.Snapshot().Reason, true)
				}
			})
		case engine.EvStuck:
			announce = true
			d.p.Notify("Internet paused", "The address cannot be confirmed; still trying. If your VPN runs on this computer, add its server.", true)
		case engine.EvResumed:
			if announce {
				announce = false
				d.p.Notify("Internet is open again", "The address was verified.", false)
			}
		case engine.EvLearnedProxy:
			d.p.Notify("Proxy address locked", ev.Text, false)
		case engine.EvWarning:
			d.p.Notify("Warning", ev.Text, true)
		case engine.EvError:
			d.p.Notify("Firewall error", ev.Text, true)
		}
	}
}

func (d *Daemon) tickLoop(s *session) {
	for n := 1; s.sleep(100 * time.Millisecond); n++ {
		s.eng.Tick()
		if n%20 == 0 {
			// the gate closes by itself unless this keeps happening
			s.fwMu.Lock()
			var restored bool
			var err error
			if !s.stopping {
				restored, err = d.p.Maintain()
			}
			s.fwMu.Unlock()
			if err != nil {
				d.logf("firewall: %v", err)
				s.eng.NetworkChange("the firewall rules could not be kept in place")
			} else if restored {
				d.logf("the firewall rules were missing and have been restored")
				s.eng.NetworkChange("firewall rules were changed by another program")
			}
		}
		if n%50 == 1 {
			s.trapped.Store(!d.p.CanVerifyClosed())
		}
	}
}

func (d *Daemon) watchNetwork(s *session) {
	last, _ := d.p.Fingerprint()
	changes := d.p.Changes()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-changes:
			time.Sleep(20 * time.Millisecond) // changes come in bursts
		case <-time.After(500 * time.Millisecond):
		}
		now, ok := d.p.Fingerprint()
		if !ok {
			s.eng.NetworkChange("network state cannot be read")
			if !s.sleep(500 * time.Millisecond) {
				return
			}
			continue
		}
		if now == last {
			continue
		}
		moved := detect.PathSignature(now) != detect.PathSignature(last)
		last = now
		if moved {
			d.logf("the Internet path changed")
			s.eng.NetworkChange("the Internet path changed (adapter, address or default route)")
			s.trip.Reset()
		} else {
			s.kick.Store(true) // unrelated change: check the address at once, without interrupting
		}
	}
}

func (d *Daemon) applyProxy(s *session) string {
	server, pac := d.p.Proxy()
	s.prober.SetProxy(detect.ProxyURL(server))
	return server + "|" + pac
}

func (d *Daemon) watchProxy(s *session) {
	last := d.applyProxy(s)
	for s.sleep(3 * time.Second) {
		server, pac := d.p.Proxy()
		if now := server + "|" + pac; now != last {
			d.logf("system proxy changed: %s -> %s", last, now)
			s.eng.ProxyChange()
			last = d.applyProxy(s)
		}
	}
}

func host(service string) string {
	_, rest, ok := strings.Cut(service, "://")
	if !ok {
		return service
	}
	rest, _, _ = strings.Cut(rest, "/")
	return rest
}

// probeLoop runs the authoritative HTTPS address checks.
func (d *Daemon) probeLoop(s *session) {
	inflight := map[policy.Channel]*atomic.Int32{}
	for _, c := range policy.Channels {
		inflight[c] = &atomic.Int32{}
	}
	var lastRound, lastLearn, lastWall time.Time
	var lastFailKick atomic.Int64
	var lastEpoch uint64
	for s.sleep(50 * time.Millisecond) {
		now := time.Now().Round(0) // wall clock, to notice sleep or clock jumps
		if !lastWall.IsZero() && now.Sub(lastWall) > 5*time.Second {
			s.eng.NetworkChange("the computer was suspended or stalled")
			s.trip.Reset()
		}
		lastWall = now

		st, epoch := s.eng.State(), s.eng.Epoch()
		if st == engine.Learning {
			if time.Since(lastLearn) > 2*time.Second && d.opMu.TryLock() {
				d.learn(s)
				d.opMu.Unlock()
				lastLearn = time.Now()
				lastWall = time.Now().Round(0)
			}
			continue
		}
		every := s.interval
		hurry := false
		switch st {
		case engine.Armed:
			// While the UDP check watches the address every second, full checks may
			// be rarer, as long as a few still fit into max_unverified.
			if s.udp.healthy() && 5*s.interval <= s.maxAge {
				every *= 2
			}
			// The last proof is getting old: ask more often, and two services at
			// once, so that one slow answer does not close the Internet.
			if hurry = s.eng.Hurry(); hurry {
				every = min(every, 700*time.Millisecond)
			}
		case engine.Paused:
			every = 700 * time.Millisecond
		case engine.Blocked:
			every = time.Second
		}
		if s.kick.Swap(false) {
			every = 0
		}
		if time.Since(lastRound) < every && epoch == lastEpoch {
			continue
		}
		if time.Since(lastRound) < 250*time.Millisecond {
			if every == 0 {
				s.kick.Store(true)
			}
			continue
		}
		fresh := epoch != lastEpoch
		lastRound, lastEpoch = time.Now(), epoch
		for _, c := range s.eng.Watched() {
			if c == policy.Proxy && s.prober.Proxy() == nil {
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
				svc := s.prober.Next(c)
				if svc == "" {
					continue
				}
				inflight[c].Add(1)
				s.loop(func() {
					defer inflight[c].Add(-1)
					r, err := s.prober.Query(s.ctx, c, svc)
					if err != nil {
						// a failed check while open is worth an early second opinion
						if st == engine.Armed && time.Now().UnixMilli()-lastFailKick.Load() > 1000 {
							lastFailKick.Store(time.Now().UnixMilli())
							s.kick.Store(true)
						}
						return
					}
					s.eng.Observe(engine.Observation{Channel: c, IP: r.IP, Country: r.Country, Source: host(svc)}, epoch)
				})
			}
		}
	}
}

// udpLoop runs the fast STUN check.
func (d *Daemon) udpLoop(s *session) {
	if len(s.stun) == 0 {
		return
	}
	var inflight atomic.Int32
	for n := 0; ; n++ {
		wait := time.Second
		if st := s.eng.State(); st == engine.Paused || st == engine.Blocked {
			wait = 700 * time.Millisecond
		}
		if !s.sleep(wait) {
			return
		}
		if inflight.Load() >= 3 {
			continue
		}
		server, epoch := s.stun[n%len(s.stun)], s.eng.Epoch()
		inflight.Add(1)
		s.loop(func() {
			defer inflight.Add(-1)
			ctx, cancel := context.WithTimeout(s.ctx, 2500*time.Millisecond)
			defer cancel()
			start := time.Now()
			a, err := s.prober.STUN(ctx, server)
			s.udp.record(time.Since(start), err)
			if err == nil {
				s.eng.Pulse()
				s.eng.Observe(engine.Observation{Channel: policy.UDP, IP: a, Source: server}, epoch)
			}
		})
	}
}

// survey collects the current addresses; epoch tells whether they are still valid.
func (d *Daemon) survey(s *session) (policy.Candidate, map[netip.Addr]string, uint64) {
	epoch := s.eng.Epoch()
	ctx, cancel := context.WithTimeout(s.ctx, detect.Timeout+time.Second)
	defer cancel()

	var mu sync.Mutex
	var udp []engine.Observation
	var wg sync.WaitGroup
	for _, server := range s.stun {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, stop := context.WithTimeout(ctx, 2500*time.Millisecond)
			defer stop()
			if a, err := s.prober.STUN(c, server); err == nil {
				mu.Lock()
				udp = append(udp, engine.Observation{Channel: policy.UDP, IP: a, Source: server})
				mu.Unlock()
			}
		}()
	}
	samples := s.prober.Survey(ctx)
	wg.Wait()

	var all []engine.Observation
	for _, x := range samples {
		all = append(all, engine.Observation{Channel: x.Channel, IP: x.IP, Country: x.Country, Source: host(x.Service)})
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
		s.eng.Observe(o, epoch)
	}
	for c := range cand {
		slices.SortFunc(cand[c], netip.Addr.Compare)
	}
	return cand, countries, epoch
}

func direct(c policy.Candidate) bool { return len(c[policy.IPv4]) > 0 || len(c[policy.IPv6]) > 0 }

// usable removes IPv6 addresses that may not be used when IPv4 is fine (IPv6
// then simply stays blocked). Any other forbidden address is returned as an error.
func (d *Daemon) usable(s *session, cand policy.Candidate) error {
	for _, c := range policy.Channels {
		for _, ip := range cand[c] {
			reason, bad := s.eng.Forbidden(ip)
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
func (d *Daemon) learn(s *session) {
	cand, countries, epoch := d.survey(s)
	if !direct(cand) || s.eng.State() != engine.Learning {
		return
	}
	if d.usable(s, cand) != nil {
		return // the gate is already closed; keep waiting for an acceptable address
	}
	if err := s.eng.Lock(cand, countries, epoch, s.prober.Proxy() != nil, true); err != nil {
		d.logf("first lock: %v", err)
		if strings.HasPrefix(err.Error(), "refused") {
			s.eng.StartBlocked(err.Error())
		}
	}
}

var errOff = errors.New("Protection is off. Turn it on first.")
