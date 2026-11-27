// Package engine is the kill switch state machine. It decides when the network
// gate is open or closed; it does not know how the gate is implemented.
package engine

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"anyvpn/internal/policy"
)

// State of the kill switch.
type State int

const (
	Learning State = iota // reading the first address; not protected yet
	Armed                 // Internet open, address being watched
	Paused                // Internet closed while re-verifying; reopens by itself if the address is acceptable
	Blocked               // Internet closed until an acceptable address returns or the user approves
)

func (s State) String() string {
	return [...]string{"LEARNING", "PROTECTED", "PAUSED", "BLOCKED"}[s]
}

// Firewall is the only thing that opens or closes the network.
type Firewall interface {
	Capture()              // remember the adapter in use right now
	InterfacesMoved() bool // adapter lock: traffic now routes through a different adapter
	Open(ipv6 bool) error  // open the gate
	Close() error          // close the gate
	KillConnections()      // reset already established connections
	// CanVerifyClosed reports whether address checks can still get answers while
	// the gate is closed. They cannot if they travel through a tunnel on this
	// computer whose own encrypted traffic the closed gate would block.
	CanVerifyClosed() bool
}

// Locator tells where an address is.
type Locator interface {
	Locate(netip.Addr) policy.Location
}

// EventKind classifies what the engine reports.
type EventKind int

const (
	EvLocked EventKind = iota
	EvBlocked
	EvPaused
	EvStuck
	EvResumed
	EvLearnedProxy
	EvError
	EvWarning
)

// Event is something worth logging or showing.
type Event struct {
	Kind EventKind
	Text string
}

// Observation is one successful address check.
type Observation struct {
	Channel policy.Channel
	IP      netip.Addr
	Country string // country reported by the service, if any
	Source  string // which service said so
}

// Options are the timing and policy settings of an engine.
type Options struct {
	Rules         policy.Rules
	MaxUnverified time.Duration
	MaxSilence    time.Duration
	AutoResume    bool
}

type cause int

const (
	causeNone     cause = iota
	causeManual         // user, leftover filters, proxy settings: only the user can undo it
	causeAddress        // unacceptable address: undone when an acceptable one is back
	causeAdapter        // adapter lock: undone when the locked adapter is back
	causeUnstable       // too many automatic reconnects
)

const (
	proxyGrace    = 6 * time.Second
	settleChange  = 800 * time.Millisecond // let Windows finish a network change
	settleSuspect = 300 * time.Millisecond
	stuckAfter    = 8 * time.Second
	resumeStable  = 3 * time.Second // an acceptable address must hold this long before reconnecting
	resumeWindow  = 3 * time.Minute
	resumeLimit   = 3 // automatic reconnects allowed per window
	maxLive       = 256
)

type seen struct {
	ip     netip.Addr
	source string
}

// Engine is safe for concurrent use.
type Engine struct {
	mu sync.Mutex

	// OnAccept, if set before first use, is told every address that is accepted.
	// It is called with the engine locked and must not call back into it.
	OnAccept func(netip.Addr, policy.Location)

	fw   Firewall
	geo  Locator
	emit func(Event)
	now  func() time.Time
	opt  Options

	state    State
	cause    cause
	reason   string
	epoch    uint64
	approved map[policy.Channel]*policy.Approval
	learn    map[policy.Channel]bool
	lastOK   map[policy.Channel]time.Time
	verified map[policy.Channel]bool
	current  map[policy.Channel]seen
	live     map[netip.Addr]string // countries reported by services

	pausedAt  time.Time
	holdUntil time.Time
	holdEpoch uint64
	stuckSent bool
	shut      bool   // the gate is known to be closed
	stopped   bool   // protection is being removed: touch nothing
	waiting   string // non empty: still learning, but the gate is closed
	warned    bool   // the user has been told why we are waiting

	lastPulse time.Time // last answer from any detector
	fastSeen  bool      // a fast detector has answered since the gate opened

	lastBad   time.Time
	goodSince time.Time
	good      int
	resumes   []time.Time
}

// New returns an engine in the Learning state.
func New(fw Firewall, geo Locator, opt Options, emit func(Event), now func() time.Time) *Engine {
	return &Engine{
		fw: fw, geo: geo, emit: emit, now: now, opt: opt,
		approved: map[policy.Channel]*policy.Approval{},
		learn:    map[policy.Channel]bool{},
		lastOK:   map[policy.Channel]time.Time{},
		verified: map[policy.Channel]bool{},
		current:  map[policy.Channel]seen{},
		live:     map[netip.Addr]string{},
	}
}

func (e *Engine) newEpoch() {
	e.epoch++
	e.verified = map[policy.Channel]bool{}
	e.current = map[policy.Channel]seen{}
	e.good = 0
}

// Epoch changes whenever earlier observations stop being meaningful.
func (e *Engine) Epoch() uint64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.epoch
}

// State returns the current state.
func (e *Engine) State() State {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.state
}

// Watched returns the channels that must be probed over HTTPS in the current state.
func (e *Engine) Watched() []policy.Channel {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []policy.Channel
	for _, c := range []policy.Channel{policy.IPv4, policy.IPv6, policy.Proxy} {
		if e.state == Blocked || e.state == Learning || e.approved[c] != nil || e.learn[c] {
			out = append(out, c)
		}
	}
	return out
}

func (e *Engine) locate(ip netip.Addr) policy.Location {
	var l policy.Location
	if e.geo != nil {
		l = e.geo.Locate(ip)
	}
	l.Live = e.live[ip]
	return l
}

// Locate returns everything known about ip.
func (e *Engine) Locate(ip netip.Addr) policy.Location {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.locate(ip.Unmap())
}

// Forbidden reports whether ip may never be used.
func (e *Engine) Forbidden(ip netip.Addr) (string, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	ip = ip.Unmap()
	return e.opt.Rules.Forbidden(ip, e.locate(ip))
}

// closeGate closes the gate unless it is known to be closed already. Windows
// makes firewall changes wait for each other, so needless ones cost seconds
// when another program is changing its own rules.
func (e *Engine) closeGate() {
	if e.stopped || e.shut {
		return
	}
	if err := e.fw.Close(); err != nil {
		e.emit(Event{EvError, "closing firewall gate: " + err.Error()})
		return
	}
	e.shut = true
}

func (e *Engine) openGate(ipv6 bool) error {
	if e.stopped {
		return errors.New("protection is being turned off")
	}
	e.shut = false
	return e.fw.Open(ipv6)
}

func (e *Engine) killConnections() {
	if !e.stopped {
		e.fw.KillConnections()
	}
}

// SetStopped makes the engine leave the firewall alone, because its filters are
// being removed. false undoes it if the removal failed.
func (e *Engine) SetStopped(stopped bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.stopped = stopped
	e.shut = false
}

func (e *Engine) block(why cause, reason string) {
	first := e.state != Blocked
	if first && why != causeManual {
		cut := e.now().Add(-resumeWindow)
		e.resumes = slices.DeleteFunc(e.resumes, func(t time.Time) bool { return t.Before(cut) })
		if len(e.resumes) >= resumeLimit {
			why = causeUnstable
			reason += " (the connection is unstable: approve by hand)"
		}
	}
	// A block only the user can lift is never downgraded to a recoverable one.
	if first || why == causeManual {
		e.cause = why
	}
	e.state = Blocked
	e.waiting = ""
	e.good = 0
	e.verified = map[policy.Channel]bool{}
	e.lastBad = e.now()
	e.closeGate()
	e.killConnections()
	e.reason = reason
	if first {
		e.emit(Event{EvBlocked, reason})
	}
}

func (e *Engine) pause(reason string) {
	e.state = Paused
	e.closeGate()
	e.reason = reason
	e.pausedAt = e.now()
	e.stuckSent = false
	e.fastSeen = false
	e.verified = map[policy.Channel]bool{}
	e.emit(Event{EvPaused, reason})
}

// StartBlocked is used when filters from a previous, uncleanly ended run are found.
func (e *Engine) StartBlocked(reason string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.block(causeManual, reason)
}

// ManualBlock cuts the Internet until the user approves.
func (e *Engine) ManualBlock() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.newEpoch()
	e.block(causeManual, "blocked by user")
}

// CloseWhileLearning keeps the gate closed until the first address has been accepted.
func (e *Engine) CloseWhileLearning(reason string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.state == Learning {
		e.holdLearning(reason, false)
	}
}

func (e *Engine) holdLearning(reason string, announce bool) {
	e.waiting, e.reason = reason, reason
	e.closeGate()
	// Say it once: every check repeats the finding, worded by its service.
	if announce && !e.warned {
		e.warned = true
		e.killConnections()
		e.emit(Event{EvBlocked, reason})
	}
}

// NetworkChange is called on any local change (adapter, address, route, sleep).
// The gate closes immediately; it reopens only after the address is verified again.
func (e *Engine) NetworkChange(reason string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.newEpoch()
	e.holdAtLeast(settleChange)
	switch e.state {
	case Armed:
		e.pause(reason)
	case Paused:
		e.closeGate()
	}
}

// Suspect is raised by a tripwire: something about the path changed, although
// Windows reported nothing. Pause first, then find out. It reports whether it
// paused; if not, the caller should check the address at once.
func (e *Engine) Suspect(reason string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	// Pausing would be a trap if nothing could be verified afterwards.
	if e.state != Armed || !e.fw.CanVerifyClosed() {
		return false
	}
	e.newEpoch()
	e.holdAtLeast(settleSuspect)
	e.pause(reason)
	return true
}

// Pulse records that a fast detector got an answer: the path is alive.
func (e *Engine) Pulse() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.lastPulse = e.now()
	if e.state == Armed {
		e.fastSeen = true
	}
}

func (e *Engine) holdAtLeast(d time.Duration) {
	if t := e.now().Add(d); t.After(e.holdUntil) {
		e.holdUntil = t
	}
}

// Hold keeps the gate closed for d (used by the self test).
func (e *Engine) Hold(reason string, d time.Duration) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.state != Armed {
		return false
	}
	e.newEpoch()
	e.holdAtLeast(d)
	e.pause(reason)
	e.holdEpoch = e.epoch
	return true
}

// Release ends a Hold.
func (e *Engine) Release() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.holdUntil = e.now()
	// If nothing changed during the hold, reopen right away (a tunnel VPN could
	// not answer probes while closed) and demand fresh proof within the grace period.
	if e.state != Paused || e.epoch != e.holdEpoch {
		return
	}
	if e.fw.InterfacesMoved() {
		e.block(causeAdapter, "traffic moved to a different network adapter")
		return
	}
	if err := e.openGate(e.approved[policy.IPv6] != nil); err != nil {
		e.emit(Event{EvError, "opening firewall gate: " + err.Error()})
		return
	}
	for c := range e.approved {
		e.lastOK[c] = e.now().Add(min(proxyGrace, e.opt.MaxUnverified) - e.opt.MaxUnverified)
	}
	e.state, e.reason, e.fastSeen = Armed, "", false
}

// Rearm re-reads the adapter in use, after the allow list or lock mode changed.
func (e *Engine) Rearm() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.state != Armed {
		return
	}
	e.fw.Capture()
	if err := e.openGate(e.approved[policy.IPv6] != nil); err != nil {
		e.emit(Event{EvError, "opening firewall gate: " + err.Error()})
		e.pause("the firewall gate could not be rebuilt")
	}
}

// ProxyChange: the Windows system proxy settings changed.
func (e *Engine) ProxyChange() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.newEpoch()
	if e.state == Armed || e.state == Paused {
		e.block(causeManual, "Windows system proxy settings changed")
	}
}

// acceptable reports whether ip is fine on channel c.
func (e *Engine) acceptable(c policy.Channel, ip netip.Addr, loc policy.Location) bool {
	r := e.opt.Rules
	if e.approved[c].Allows(r, ip, loc) {
		return true
	}
	// UDP normally leaves through the same address as TCP.
	if c == policy.UDP {
		other := policy.IPv4
		if ip.Is6() {
			other = policy.IPv6
		}
		return e.approved[other].Allows(r, ip, loc)
	}
	return false
}

// relevant reports whether what channel c shows matters: whether other programs
// could use it while the gate is open.
func (e *Engine) relevant(c policy.Channel) bool {
	if c == policy.UDP || len(e.approved) == 0 {
		return true // nothing approved yet: everything counts
	}
	return e.approved[c] != nil || e.learn[c]
}

// Observe records a successful check that was started during the given epoch.
func (e *Engine) Observe(o Observation, epoch uint64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if epoch != e.epoch || !o.IP.IsValid() {
		return // stale: the network changed after this check started
	}
	c, ip := o.Channel, o.IP.Unmap()
	if o.Country != "" {
		if len(e.live) >= maxLive {
			e.live = map[netip.Addr]string{}
		}
		e.live[ip] = o.Country
	}
	e.lastPulse = e.now()
	if !e.relevant(c) {
		return // for example IPv6 seen by us while IPv6 is blocked for everyone else
	}
	e.current[c] = seen{ip, o.Source}
	loc := e.locate(ip)

	if reason, bad := e.opt.Rules.Forbidden(ip, loc); bad {
		reason = fmt.Sprintf("%s %s (seen by %s)", c, reason, o.Source)
		switch e.state {
		case Armed, Paused:
			e.block(causeAddress, reason)
		case Learning:
			// IPv6 alone is not announced: it can simply be left blocked.
			e.holdLearning(reason, c != policy.IPv6)
		case Blocked:
			e.lastBad, e.good = e.now(), 0
			e.reason = reason
		}
		return
	}

	switch e.state {
	case Learning:
		return
	case Blocked:
		e.recover(c, ip, loc)
		return
	}

	if e.approved[c] == nil && c != policy.UDP {
		if e.learn[c] {
			delete(e.learn, c)
			a := policy.NewApproval()
			a.Add(e.opt.Rules, ip, loc)
			e.approved[c] = a
			e.lastOK[c] = e.now()
			e.verified[c] = true
			e.accepted(ip, loc)
			e.emit(Event{EvLearnedProxy, fmt.Sprintf("%s locked to %s (%s)", c, ip, loc)})
			e.tryResume()
		}
		return
	}
	if !e.acceptable(c, ip, loc) {
		e.block(causeAddress, fmt.Sprintf("%s address changed to %s (%s, seen by %s)", c, ip, loc, o.Source))
		return
	}
	e.lastOK[c] = e.now()
	e.verified[c] = true
	e.accepted(ip, loc)
	e.tryResume()
}

func (e *Engine) accepted(ip netip.Addr, loc policy.Location) {
	if e.OnAccept != nil {
		e.OnAccept(ip, loc)
	}
}

// Approved reports whether ip itself is approved at the moment.
func (e *Engine) Approved(ip netip.Addr) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, a := range e.approved {
		if a.Has(e.opt.Rules, ip.Unmap()) {
			return true
		}
	}
	return false
}

// Revoke takes back the approval of ip. If it is the address in use and nothing
// else accepts it, the Internet is blocked.
func (e *Engine) Revoke(ip netip.Addr) {
	e.mu.Lock()
	defer e.mu.Unlock()
	ip = ip.Unmap()
	for _, a := range e.approved {
		a.Remove(e.opt.Rules, ip)
	}
	if e.state != Armed && e.state != Paused {
		return
	}
	for _, c := range policy.Channels {
		s, ok := e.current[c]
		if ok && s.ip == ip && e.approved[c] != nil && !e.acceptable(c, ip, e.locate(ip)) {
			e.block(causeAddress, fmt.Sprintf("%s address %s was removed from the accepted list", c, ip))
			return
		}
	}
}

// Snapshot is the state of the engine in a form a window can show.
type Snapshot struct {
	State      State
	Closed     bool // other programs have no Internet
	Reason     string
	Channel    policy.Channel
	IP         netip.Addr // zero if nothing was seen yet
	Location   policy.Location
	AutoResume bool // a block will end by itself when an accepted address returns
}

// Snapshot returns the current state.
func (e *Engine) Snapshot() Snapshot {
	e.mu.Lock()
	defer e.mu.Unlock()
	s := Snapshot{State: e.state, Reason: e.reason}
	s.Closed = e.state == Paused || e.state == Blocked || (e.state == Learning && e.waiting != "")
	for _, c := range policy.Channels {
		if v, ok := e.current[c]; ok {
			s.Channel, s.IP, s.Location = c, v.ip, e.locate(v.ip)
			break
		}
	}
	s.AutoResume = e.state == Blocked && e.opt.AutoResume && (e.cause == causeAddress || e.cause == causeAdapter) && len(e.approved) > 0
	return s
}

// recover reopens a block caused by a bad address once good ones have held for a while.
func (e *Engine) recover(c policy.Channel, ip netip.Addr, loc policy.Location) {
	if !e.opt.AutoResume || (e.cause != causeAddress && e.cause != causeAdapter) || len(e.approved) == 0 {
		return
	}
	// A channel with no approval (the proxy not learned yet) says nothing either way.
	if e.approved[c] == nil && c != policy.UDP {
		return
	}
	if !e.acceptable(c, ip, loc) {
		e.lastBad, e.good = e.now(), 0
		e.reason = fmt.Sprintf("%s address is %s (%s)", c, ip, loc)
		return
	}
	if c != policy.IPv4 && c != policy.IPv6 {
		return
	}
	now := e.now()
	if e.good == 0 {
		e.goodSince = now
	}
	e.good++
	e.verified[c] = true
	e.lastOK[c] = now
	if e.good < 2 || now.Sub(e.goodSince) < resumeStable || now.Sub(e.lastBad) < resumeStable || e.fw.InterfacesMoved() {
		return
	}
	for ch := range e.approved {
		if (ch == policy.IPv4 || ch == policy.IPv6) && !e.verified[ch] {
			return
		}
	}
	e.resumes = append(e.resumes, now)
	e.state, e.cause = Paused, causeNone
	e.reason = "an accepted address is back"
	e.pausedAt, e.holdUntil, e.stuckSent = now, now, true // stuckSent: announce the resume
	e.tryResume()
}

func (e *Engine) tryResume() {
	if e.state != Paused || e.now().Before(e.holdUntil) || len(e.approved) == 0 {
		return
	}
	for c := range e.approved {
		// A local proxy has no Internet while the gate is closed, and UDP answers
		// can be lost, so only the direct channels must be proven first.
		if c != policy.IPv4 && c != policy.IPv6 {
			continue
		}
		if !e.verified[c] || e.now().Sub(e.lastOK[c]) > e.opt.MaxUnverified {
			return
		}
	}
	if e.fw.InterfacesMoved() {
		e.block(causeAdapter, "traffic moved to a different network adapter")
		return
	}
	if err := e.openGate(e.approved[policy.IPv6] != nil); err != nil {
		e.emit(Event{EvError, "opening firewall gate: " + err.Error()})
		return
	}
	if e.approved[policy.Proxy] != nil && !e.verified[policy.Proxy] {
		// The proxy address must now be confirmed within a short grace period.
		grace := min(proxyGrace, e.opt.MaxUnverified)
		e.lastOK[policy.Proxy] = e.now().Add(grace - e.opt.MaxUnverified)
	}
	e.state, e.reason, e.fastSeen = Armed, "", false
	e.emit(Event{EvResumed, "address verified; Internet open"})
}

// Tick enforces freshness: no recent proof of the address means no Internet.
func (e *Engine) Tick() {
	e.mu.Lock()
	defer e.mu.Unlock()
	switch e.state {
	case Armed:
		for c := range e.approved {
			if c != policy.UDP && e.now().Sub(e.lastOK[c]) > e.opt.MaxUnverified {
				e.pause(fmt.Sprintf("cannot verify %s address", c))
				return
			}
		}
		if e.fastSeen && e.opt.MaxSilence > 0 && e.now().Sub(e.lastPulse) > e.opt.MaxSilence {
			e.fastSeen = false // judge each silence once
			if e.fw.CanVerifyClosed() {
				e.newEpoch()
				e.pause(fmt.Sprintf("no answer from the network for %s", e.opt.MaxSilence))
			}
		}
	case Paused:
		e.tryResume()
		if e.state == Paused && !e.stuckSent && e.now().Sub(e.pausedAt) > stuckAfter {
			e.stuckSent = true
			e.emit(Event{EvStuck, e.reason})
		}
	}
}

// Lock approves the candidate and opens the Internet. It fails if the network
// changed since the candidate was collected, or if any address is forbidden.
// countries holds what the services reported. automatic is true for the first
// lock, which nobody confirms.
func (e *Engine) Lock(cand policy.Candidate, countries map[netip.Addr]string, epoch uint64, proxyConfigured, automatic bool) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if epoch != e.epoch {
		return errors.New("the network changed while checking; try again")
	}
	if len(cand[policy.IPv4]) == 0 && len(cand[policy.IPv6]) == 0 {
		return errors.New("no public address could be read")
	}
	for ip, cc := range countries {
		if cc != "" {
			e.live[ip.Unmap()] = cc
		}
	}
	approved := map[policy.Channel]*policy.Approval{}
	for _, c := range policy.Channels {
		for _, ip := range cand[c] {
			ip = ip.Unmap()
			loc := e.locate(ip)
			if reason, bad := e.opt.Rules.Forbidden(ip, loc); bad {
				return fmt.Errorf("refused: %s", reason)
			}
			if automatic && len(e.opt.Rules.BlockCountries) > 0 && loc.Effective() == "" {
				return fmt.Errorf("refused: the country of %s is unknown; approve it by hand if you trust it", ip)
			}
			if approved[c] == nil {
				approved[c] = policy.NewApproval()
			}
			approved[c].Add(e.opt.Rules, ip, loc)
		}
	}
	e.fw.Capture()
	if err := e.openGate(approved[policy.IPv6] != nil); err != nil {
		return fmt.Errorf("firewall: %w", err)
	}
	e.newEpoch()
	e.approved = approved
	e.learn = map[policy.Channel]bool{}
	if proxyConfigured && approved[policy.Proxy] == nil {
		e.learn[policy.Proxy] = true
	}
	for c, ips := range cand {
		if len(ips) > 0 {
			e.lastOK[c] = e.now()
			e.current[c] = seen{ips[0].Unmap(), "approval"}
		}
	}
	e.state, e.cause, e.reason, e.waiting, e.warned = Armed, causeNone, "", "", false
	e.fastSeen, e.resumes = false, nil
	for _, ips := range cand {
		for _, ip := range ips {
			e.accepted(ip.Unmap(), e.locate(ip.Unmap()))
		}
	}
	e.emit(Event{EvLocked, e.format(cand)})
	for _, ip := range cand[policy.UDP] {
		if !approved[policy.IPv4].Allows(e.opt.Rules, ip, e.locate(ip.Unmap())) {
			e.emit(Event{EvWarning, fmt.Sprintf("UDP leaves through a different address (%s) than TCP", ip)})
			break
		}
	}
	return nil
}

// Covers reports whether every address in again would be accepted after
// approving cand. VPNs that rotate addresses can still be approved this way.
func (e *Engine) Covers(cand, again policy.Candidate) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	r := e.opt.Rules
	for c, ips := range again {
		a := policy.NewApproval()
		for _, ip := range cand[c] {
			a.Add(r, ip, e.locate(ip.Unmap()))
		}
		if c == policy.UDP {
			for _, ip := range cand[policy.IPv4] {
				a.Add(r, ip, e.locate(ip.Unmap()))
			}
		}
		for _, ip := range ips {
			loc := e.locate(ip.Unmap())
			if _, bad := r.Forbidden(ip, loc); bad || !a.Allows(r, ip, loc) {
				return false
			}
		}
	}
	return true
}

// SetOptions applies a changed policy at once.
func (e *Engine) SetOptions(opt Options) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.opt = opt
	// While learning or blocked the next observation is judged by the new rules;
	// nothing opens here.
	if e.state != Armed && e.state != Paused {
		return
	}
	for _, c := range policy.Channels {
		s, ok := e.current[c]
		if !ok {
			continue
		}
		loc := e.locate(s.ip)
		if reason, bad := opt.Rules.Forbidden(s.ip, loc); bad {
			e.block(causeAddress, fmt.Sprintf("%s %s", c, reason))
			return
		}
		if e.approved[c] != nil && !e.acceptable(c, s.ip, loc) {
			e.block(causeAddress, fmt.Sprintf("%s address %s is no longer accepted by the new settings", c, s.ip))
			return
		}
	}
}

func (e *Engine) format(c policy.Candidate) string {
	var parts []string
	for _, ch := range policy.Channels {
		for _, ip := range c[ch] {
			parts = append(parts, fmt.Sprintf("%s %s (%s)", ch, ip, e.locate(ip.Unmap())))
		}
	}
	return strings.Join(parts, ", ")
}

// Report is the human readable status block for the console panel.
func (e *Engine) Report() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	var b strings.Builder
	fmt.Fprintf(&b, "State    : %s", e.state)
	if e.state == Learning && e.waiting != "" {
		b.WriteString(" (Internet closed, waiting for an acceptable address)")
	}
	b.WriteByte('\n')
	if e.reason != "" {
		fmt.Fprintf(&b, "Reason   : %s\n", e.reason)
	}
	if e.state == Blocked {
		if e.opt.AutoResume && (e.cause == causeAddress || e.cause == causeAdapter) && len(e.approved) > 0 {
			b.WriteString("Next     : reconnects by itself when an accepted address is back\n")
		} else {
			b.WriteString("Next     : type 'approve' to reconnect\n")
		}
	}
	for _, c := range policy.Channels {
		approved := e.approved[c].Describe(e.opt.Rules)
		s, ok := e.current[c]
		if approved == "" {
			if !ok && !e.learn[c] && c != policy.IPv6 {
				continue
			}
			switch {
			case e.learn[c]:
				approved = "(waiting for first result)"
			case c == policy.IPv6 && e.state != Learning:
				approved = "(none: IPv6 is blocked)"
			default:
				approved = "-"
			}
		}
		cur := "-"
		if ok {
			cur = fmt.Sprintf("%s (%s)", s.ip, e.locate(s.ip))
		}
		fmt.Fprintf(&b, "%-8s : seen %s\n           accepted %s\n", c, cur, approved)
	}
	return b.String()
}

// Summary is the short information used by the tray icon.
func (e *Engine) Summary() (state State, closed bool, text string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	state = e.state
	closed = state == Paused || state == Blocked || (state == Learning && e.waiting != "")
	for _, c := range policy.Channels {
		if s, ok := e.current[c]; ok {
			text = s.ip.String()
			if cc := e.locate(s.ip).Effective(); cc != "" {
				text += " " + cc
			}
			break
		}
	}
	return state, closed, text
}

// CurrentAddresses returns the addresses last seen, one per channel.
func (e *Engine) CurrentAddresses() policy.Candidate {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := policy.Candidate{}
	for c, s := range e.current {
		out[c] = []netip.Addr{s.ip}
	}
	return out
}
