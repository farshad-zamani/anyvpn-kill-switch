package engine

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"anyvpn/internal/policy"
)

type fakeFW struct {
	open, v6, moved bool
	trapped         bool   // checks cannot get through while closed
	tunnel          string // the VPN tunnel here that carries the Internet
	tunnelAsks      int
	kills, captures int
	opens, closes   int
	openErr         error
}

func (f *fakeFW) Tunnel(bool) string { f.tunnelAsks++; return f.tunnel }

func (f *fakeFW) Capture()              { f.captures++ }
func (f *fakeFW) InterfacesMoved() bool { return f.moved }
func (f *fakeFW) Open(v6 bool) error {
	if f.openErr != nil {
		return f.openErr
	}
	f.opens++
	f.open, f.v6 = true, v6
	return nil
}
func (f *fakeFW) Close() error          { f.closes++; f.open = false; return nil }
func (f *fakeFW) CanVerifyClosed() bool { return !f.trapped }
func (f *fakeFW) KillConnections()      { f.kills++ }

var (
	ipA  = netip.MustParseAddr("5.6.7.8")  // DE, AS100
	ipA2 = netip.MustParseAddr("5.6.99.1") // DE, AS100 (same provider, other range)
	ipA3 = netip.MustParseAddr("5.9.0.1")  // DE, AS200 (same country, other provider)
	ipB  = netip.MustParseAddr("9.9.9.10") // NL, AS300
	ipX  = netip.MustParseAddr("44.1.2.3") // XA: the country the tests block
	px   = netip.MustParseAddr("45.1.2.3") // DE
)

type fakeGeo map[netip.Addr]policy.Location

func (g fakeGeo) Locate(a netip.Addr) policy.Location { return g[a] }

var geo = fakeGeo{
	ipA:  {Country: "DE", ASN: 100},
	ipA2: {Country: "DE", ASN: 100},
	ipA3: {Country: "DE", ASN: 200},
	ipB:  {Country: "NL", ASN: 300},
	ipX:  {Country: "XA", ASN: 400},
	px:   {Country: "DE", ASN: 100},
}

type rig struct {
	e      *Engine
	fw     *fakeFW
	t      time.Time
	opt    Options
	events []Event
}

func defaults() Options {
	return Options{
		Rules:               policy.Rules{Follow: policy.FollowIP, PrefixBits: 32},
		MaxUnverified:       10 * time.Second,
		MaxUnverifiedTunnel: time.Minute,
		MaxSilence:          3 * time.Second,
		AutoResume:          true,
	}
}

func newRig(change ...func(*Options)) *rig {
	r := &rig{fw: &fakeFW{}, t: time.Unix(1000, 0), opt: defaults()}
	for _, f := range change {
		f(&r.opt)
	}
	r.e = New(r.fw, geo, r.opt, func(ev Event) { r.events = append(r.events, ev) }, func() time.Time { return r.t })
	return r
}

func blockXA(o *Options)  { o.Rules.BlockCountries = []string{"XA"} }
func noResume(o *Options) { o.AutoResume = false }

func (r *rig) wait(d time.Duration) { r.t = r.t.Add(d); r.e.Tick() }
func (r *rig) see(c policy.Channel, ip netip.Addr) {
	r.e.Observe(Observation{Channel: c, IP: ip, Source: "test"}, r.e.Epoch())
}
func (r *rig) lock(t *testing.T, c policy.Candidate) {
	t.Helper()
	if err := r.e.Lock(c, nil, r.e.Epoch(), len(c[policy.Proxy]) > 0, false); err != nil {
		t.Fatal(err)
	}
}
func (r *rig) expect(t *testing.T, s State) {
	t.Helper()
	if r.e.State() != s {
		t.Fatalf("state %v, want %v (%s)", r.e.State(), s, r.e.Report())
	}
	if s != Learning && r.fw.open != (s == Armed) {
		t.Fatalf("state %v but gate open=%v", s, r.fw.open)
	}
}

// feed reports an address every second for n seconds.
func (r *rig) feed(c policy.Channel, ip netip.Addr, n int) {
	for range n {
		r.see(c, ip)
		r.wait(time.Second)
	}
}

func one(ip netip.Addr) policy.Candidate { return policy.Candidate{policy.IPv4: {ip}} }

func TestChangedAddressBlocks(t *testing.T) {
	r := newRig(noResume)
	r.lock(t, one(ipA))
	r.expect(t, Armed)
	if r.fw.v6 {
		t.Fatal("IPv6 must stay blocked when it was not seen")
	}
	r.see(policy.IPv4, ipB)
	r.expect(t, Blocked)
	if r.fw.kills != 1 {
		t.Fatal("existing connections not reset")
	}
	// with auto_resume off the old address must not reopen by itself
	r.feed(policy.IPv4, ipA, 20)
	r.expect(t, Blocked)
	r.lock(t, one(ipB))
	r.expect(t, Armed)
}

func TestAutoResumeNeedsStableAcceptedAddress(t *testing.T) {
	r := newRig()
	r.lock(t, one(ipA))
	r.see(policy.IPv4, ipB)
	r.expect(t, Blocked)
	r.see(policy.IPv4, ipA)
	r.see(policy.IPv4, ipA)
	r.expect(t, Blocked) // not stable yet
	r.wait(2 * time.Second)
	r.see(policy.IPv4, ipB) // a bad answer restarts the clock
	r.wait(2 * time.Second)
	r.see(policy.IPv4, ipA)
	r.wait(2 * time.Second)
	r.see(policy.IPv4, ipA)
	r.expect(t, Blocked)
	r.wait(2 * time.Second)
	r.see(policy.IPv4, ipA)
	r.expect(t, Armed)
}

// An unstable connection still reconnects by itself, but only after it has held
// much longer.
func TestFlappingSlowsAutoResume(t *testing.T) {
	r := newRig()
	r.lock(t, one(ipA))
	for i := range resumeLimit {
		r.see(policy.IPv4, ipB)
		r.expect(t, Blocked)
		r.feed(policy.IPv4, ipA, 6)
		if r.e.State() != Armed {
			t.Fatalf("round %d did not resume", i)
		}
	}
	r.see(policy.IPv4, ipB)
	if !strings.Contains(r.e.Report(), "unstable") {
		t.Fatal(r.e.Report())
	}
	r.feed(policy.IPv4, ipA, 30)
	r.expect(t, Blocked)
	r.feed(policy.IPv4, ipA, 35)
	r.expect(t, Armed)
}

func TestManualBlockNeverResumes(t *testing.T) {
	r := newRig()
	r.lock(t, one(ipA))
	r.e.ManualBlock()
	r.feed(policy.IPv4, ipA, 20)
	r.expect(t, Blocked)

	// a user block on top of an automatic one stays a user block
	r = newRig()
	r.lock(t, one(ipA))
	r.see(policy.IPv4, ipB)
	r.e.ManualBlock()
	r.feed(policy.IPv4, ipA, 20)
	r.expect(t, Blocked)
}

func TestBlockedCountry(t *testing.T) {
	r := newRig(blockXA)
	if r.e.Lock(one(ipX), nil, r.e.Epoch(), false, false) == nil || r.fw.open {
		t.Fatal("approved an address in a blocked country")
	}
	r.lock(t, one(ipA))
	r.see(policy.IPv4, ipX)
	r.expect(t, Blocked)
	// cannot be approved while there
	if r.e.Lock(one(ipX), nil, r.e.Epoch(), false, false) == nil {
		t.Fatal("approved while blocked")
	}
	r.expect(t, Blocked)
	r.feed(policy.IPv4, ipA, 8)
	r.expect(t, Armed)
}

func TestBlockedCountryFromLiveReportWinsOverDatabase(t *testing.T) {
	r := newRig(blockXA)
	r.lock(t, one(ipA))
	r.e.Observe(Observation{Channel: policy.IPv4, IP: ipA, Country: "XA", Source: "trace"}, r.e.Epoch())
	r.expect(t, Blocked)
}

func TestBlockedCountryBeatsTrustedRange(t *testing.T) {
	r := newRig(blockXA, func(o *Options) { o.Rules.TrustRanges = []netip.Prefix{netip.MustParsePrefix("44.0.0.0/8")} })
	r.lock(t, one(ipA))
	r.see(policy.IPv4, ipX)
	r.expect(t, Blocked)
}

func TestLearningWithForbiddenAddressStaysClosed(t *testing.T) {
	r := newRig(blockXA)
	r.fw.open = true // nothing installed yet: traffic flows
	r.see(policy.IPv4, ipX)
	if r.e.State() != Learning || r.fw.open {
		t.Fatal("gate must close while waiting")
	}
	if _, closed, _ := r.e.Summary(); !closed {
		t.Fatal("summary must say closed")
	}
	// the address that follows (a VPN connecting) is not taken on its own
	err := r.e.Lock(one(ipA), nil, r.e.Epoch(), false, true)
	if err == nil || !strings.HasPrefix(err.Error(), "refused") || r.fw.open {
		t.Fatal("a new address was accepted without the user", err)
	}
	// the user approves it
	r.lock(t, one(ipA))
	r.expect(t, Armed)
}

// Removing an address also removes what its country or provider would accept,
// also from what is remembered for the next start.
func TestRemovedAddressStaysRemoved(t *testing.T) {
	country := func(o *Options) { o.Rules.Follow = policy.FollowCountry }
	r := newRig(country)
	r.lock(t, one(ipA))
	m, _ := r.e.Memory()
	r.e.Revoke(ipA)
	r.expect(t, Blocked)
	after, ok := r.e.Memory()
	if !ok || len(after.Approved[policy.IPv4].Countries) != 0 {
		t.Fatal("the country is still remembered", after)
	}

	m.Forget(defaults().Rules, ipA) // removed while protection is off
	for _, memory := range []Memory{after, m} {
		next := newRig(country)
		if !next.e.Restore(memory, false, "turned on") {
			t.Fatal("not restored")
		}
		next.feed(policy.IPv4, ipA, 20)
		next.expect(t, Blocked)
		next.feed(policy.IPv4, ipA3, 20) // same country
		next.expect(t, Blocked)
	}

	// what an older version left behind: a country without any address
	next := newRig(country)
	next.e.Restore(Memory{Approved: map[policy.Channel]policy.Saved{policy.IPv4: {Countries: []string{"DE"}, ASNs: []uint32{100}}}}, false, "x")
	next.feed(policy.IPv4, ipA, 20)
	next.expect(t, Blocked)
}

func TestAutomaticLockRefusesUnknownCountry(t *testing.T) {
	unknown := netip.MustParseAddr("46.1.2.3")
	r := newRig(blockXA)
	if r.e.Lock(one(unknown), nil, r.e.Epoch(), false, true) == nil {
		t.Fatal("unknown country accepted without the user")
	}
	if err := r.e.Lock(one(unknown), nil, r.e.Epoch(), false, false); err != nil {
		t.Fatal(err)
	}
}

func TestTrustedAndBlockedRanges(t *testing.T) {
	r := newRig(func(o *Options) {
		o.Rules.TrustRanges = []netip.Prefix{netip.MustParsePrefix("9.9.9.0/24")}
		o.Rules.BlockRanges = []netip.Prefix{netip.MustParsePrefix("5.6.99.0/24")}
	})
	r.lock(t, one(ipA))
	r.see(policy.IPv4, ipB)
	r.expect(t, Armed)
	r.see(policy.IPv4, ipA2)
	r.expect(t, Blocked)
}

func TestPrefixWidth(t *testing.T) {
	r := newRig(func(o *Options) { o.Rules.PrefixBits = 16 })
	r.lock(t, one(ipA))
	r.see(policy.IPv4, ipA2)
	r.expect(t, Armed)
	r.see(policy.IPv4, ipA3)
	r.expect(t, Blocked)
}

func TestFollowCountryAndNetwork(t *testing.T) {
	r := newRig(func(o *Options) { o.Rules.Follow = policy.FollowCountry })
	r.lock(t, one(ipA))
	r.see(policy.IPv4, ipA2)
	r.see(policy.IPv4, ipA3)
	r.expect(t, Armed)
	r.see(policy.IPv4, ipB)
	r.expect(t, Blocked)

	r = newRig(func(o *Options) { o.Rules.Follow = policy.FollowNetwork })
	r.lock(t, one(ipA))
	r.see(policy.IPv4, ipA2)
	r.expect(t, Armed)
	r.see(policy.IPv4, ipA3) // same country, different operator
	r.expect(t, Blocked)

	r = newRig(func(o *Options) { o.Rules.Follow = policy.FollowNetwork })
	r.lock(t, one(ipA))
	r.see(policy.IPv4, netip.MustParseAddr("46.1.2.3")) // unknown location
	r.expect(t, Blocked)
}

func TestRuleChangeAppliesAtOnce(t *testing.T) {
	r := newRig()
	r.lock(t, one(ipA))
	r.see(policy.IPv4, ipA)
	opt := r.opt
	opt.Rules.BlockCountries = []string{"DE"}
	r.e.SetOptions(opt)
	r.expect(t, Blocked)
}

func TestCovers(t *testing.T) {
	r := newRig()
	if r.e.Covers(one(ipA), one(ipA2)) {
		t.Fatal("exact mode must require the same address")
	}
	r = newRig(func(o *Options) { o.Rules.Follow = policy.FollowNetwork })
	if !r.e.Covers(one(ipA), one(ipA2)) || r.e.Covers(one(ipA), one(ipB)) {
		t.Fatal("network mode")
	}
}

func TestNetworkChangeClosesAtOnceAndResumesOnlyAfterProof(t *testing.T) {
	r := newRig()
	r.lock(t, one(ipA))
	old := r.e.Epoch()
	r.e.NetworkChange("x")
	r.expect(t, Paused)
	r.e.Observe(Observation{Channel: policy.IPv4, IP: ipA}, old) // stale proof
	r.wait(2 * time.Second)
	r.expect(t, Paused)
	r.see(policy.IPv4, ipA)
	r.expect(t, Armed)
}

func TestSettlePeriod(t *testing.T) {
	r := newRig()
	r.lock(t, one(ipA))
	r.e.NetworkChange("x")
	r.see(policy.IPv4, ipA)
	r.expect(t, Paused)
	r.wait(time.Second)
	r.expect(t, Armed)
}

func TestSuspectPausesThenVerifies(t *testing.T) {
	r := newRig()
	r.lock(t, one(ipA))
	before := r.e.Epoch()
	r.e.Suspect("reset")
	r.expect(t, Paused)
	r.e.Observe(Observation{Channel: policy.IPv4, IP: ipA}, before) // started before the alarm
	r.wait(time.Second)
	r.expect(t, Paused)
	if r.fw.kills != 0 {
		t.Fatal("a suspicion alone must not reset connections")
	}
	r.see(policy.IPv4, ipA)
	r.expect(t, Armed)
	r.e.Suspect("reset")
	r.see(policy.IPv4, ipB)
	r.expect(t, Blocked)
}

func TestSilenceFromFastDetectorsPauses(t *testing.T) {
	r := newRig()
	r.lock(t, one(ipA))
	r.wait(8 * time.Second) // no fast detector yet: only max_unverified applies
	r.expect(t, Armed)
	r.see(policy.IPv4, ipA)
	r.e.Pulse()
	r.wait(2 * time.Second)
	r.expect(t, Armed)
	r.wait(2 * time.Second)
	r.expect(t, Paused)
	r.wait(time.Second)
	r.see(policy.IPv4, ipA)
	r.expect(t, Armed)
	r.wait(5 * time.Second) // detectors gone for good: no endless pausing
	r.expect(t, Armed)
}

func TestUnverifiableCloses(t *testing.T) {
	r := newRig()
	r.lock(t, one(ipA))
	r.wait(9 * time.Second)
	r.expect(t, Armed)
	r.wait(2 * time.Second)
	r.expect(t, Paused)
	r.wait(20 * time.Second)
	r.expect(t, Paused)
	r.see(policy.IPv4, ipA)
	r.expect(t, Armed)
}

func hasNote(r *rig, part string) bool {
	for _, ev := range r.events {
		if ev.Kind == EvNote && strings.Contains(ev.Text, part) {
			return true
		}
	}
	return false
}

func TestSilentTunnelIsAnOutageNotALeak(t *testing.T) {
	r := newRig()
	r.fw.tunnel = "tun1"
	r.lock(t, one(ipA))
	for range 50 {
		r.wait(time.Second)
	}
	r.expect(t, Armed) // 50 s without an answer, but everything still enters the tunnel
	if !hasNote(r, "staying open") {
		t.Fatal("the longer wait is not written to the log")
	}
	r.see(policy.IPv4, ipA)
	r.expect(t, Armed)
	if !hasNote(r, "confirmed again after 50s") {
		t.Fatalf("the end of the wait is not written to the log: %v", r.events)
	}
	for range 61 {
		r.wait(time.Second)
	}
	r.expect(t, Paused) // max_unverified_tunnel still ends it
	r.see(policy.IPv4, ipA)
	r.expect(t, Armed)
}

func TestTunnelPatienceNeverHidesAWrongAddress(t *testing.T) {
	r := newRig(noResume)
	r.fw.tunnel = "tun1"
	r.lock(t, one(ipA))
	r.wait(30 * time.Second)
	r.expect(t, Armed)
	r.see(policy.IPv4, ipB)
	r.expect(t, Blocked)
}

func TestTunnelPatienceNeedsTheSameTunnel(t *testing.T) {
	for _, now := range []string{"", "tun2"} {
		r := newRig()
		r.fw.tunnel = "tun1"
		r.lock(t, one(ipA))
		r.wait(5 * time.Second)
		r.fw.tunnel = now // routes moved: to the physical adapter, or another tunnel
		r.wait(6 * time.Second)
		r.expect(t, Paused)
	}

	// The address was confirmed outside a tunnel: a tunnel showing up later is
	// no reason to wait longer.
	r := newRig()
	r.lock(t, one(ipA))
	r.fw.tunnel = "tun1"
	r.wait(11 * time.Second)
	r.expect(t, Paused)

	// Without a tunnel, nothing changes.
	r = newRig()
	r.lock(t, one(ipA))
	r.wait(9 * time.Second)
	r.expect(t, Armed)
	r.wait(2 * time.Second)
	r.expect(t, Paused)
}

func TestTunnelPatienceCanBeTurnedOff(t *testing.T) {
	r := newRig(func(o *Options) { o.MaxUnverifiedTunnel = 0 })
	r.fw.tunnel = "tun1"
	r.lock(t, one(ipA))
	r.wait(11 * time.Second)
	r.expect(t, Paused)
}

func TestTunnelPatienceAsksTheSystemSparingly(t *testing.T) {
	r := newRig()
	r.fw.tunnel = "tun1"
	r.lock(t, one(ipA))
	r.wait(11 * time.Second)
	before := r.fw.tunnelAsks
	for range 30 {
		r.t = r.t.Add(100 * time.Millisecond)
		r.e.Tick()
	}
	if n := r.fw.tunnelAsks - before; n > 4 {
		t.Fatalf("asked %d times in 3 seconds", n)
	}
	r.expect(t, Armed)
}

func TestBrokenConnectionThroughTheSameTunnelIsCheckedOnly(t *testing.T) {
	r := newRig()
	r.fw.tunnel = "tun1"
	r.lock(t, one(ipA))
	if r.e.Suspect("reset") {
		t.Fatal("paused although everything still enters the same tunnel")
	}
	r.expect(t, Armed)
	r.see(policy.IPv4, ipA)
	r.e.Pulse()
	r.wait(2 * time.Second)
	r.wait(2 * time.Second) // silence of the fast detectors inside the tunnel
	r.expect(t, Armed)
	r.fw.tunnel = ""
	r.wait(time.Second)
	if !r.e.Suspect("reset") {
		t.Fatal("outside the tunnel a broken connection must pause")
	}
	r.expect(t, Paused)
}

func TestHurryBeforeTheProofIsTooOld(t *testing.T) {
	r := newRig()
	if r.e.Hurry() {
		t.Fatal("nothing to hurry for while learning")
	}
	r.lock(t, policy.Candidate{policy.IPv4: {ipA}, policy.UDP: {ipA}})
	r.wait(4 * time.Second)
	if r.e.Hurry() {
		t.Fatal("a recent proof needs no hurry")
	}
	r.see(policy.UDP, ipA) // UDP answers do not prove the HTTPS address
	r.wait(2 * time.Second)
	if !r.e.Hurry() {
		t.Fatal("half of max_unverified has passed without proof")
	}
	r.see(policy.IPv4, ipA)
	if r.e.Hurry() {
		t.Fatal("a fresh proof ends the hurry")
	}
	r.wait(11 * time.Second)
	r.expect(t, Paused)
	if r.e.Hurry() {
		t.Fatal("paused: the paused schedule applies, not the hurry")
	}
}

func TestUDPChannel(t *testing.T) {
	r := newRig()
	r.lock(t, policy.Candidate{policy.IPv4: {ipA}, policy.UDP: {ipA}})
	r.see(policy.UDP, ipA)
	r.expect(t, Armed)
	r.see(policy.UDP, ipB)
	r.expect(t, Blocked)

	// UDP never answered at approval: the TCP address is the reference
	r = newRig()
	r.lock(t, one(ipA))
	r.see(policy.UDP, ipA)
	r.expect(t, Armed)
	r.see(policy.UDP, ipB)
	r.expect(t, Blocked)

	// a separate UDP exit that the user approved stays accepted, with a warning
	r = newRig()
	r.lock(t, policy.Candidate{policy.IPv4: {ipA}, policy.UDP: {ipB}})
	r.see(policy.UDP, ipB)
	r.expect(t, Armed)
	if r.events[len(r.events)-1].Kind != EvWarning {
		t.Fatal("no warning about the UDP address")
	}
	// UDP silence alone never pauses
	r.feed(policy.IPv4, ipA, 30)
	r.expect(t, Armed)
}

func TestUDPAnswersAloneDoNotReopen(t *testing.T) {
	r := newRig()
	r.lock(t, policy.Candidate{policy.IPv4: {ipA}, policy.UDP: {ipA}})
	r.e.NetworkChange("x")
	r.wait(time.Second)
	r.see(policy.UDP, ipA)
	r.expect(t, Paused)
}

func TestIPv6BlockedIsIgnored(t *testing.T) {
	r := newRig(blockXA)
	r.lock(t, one(ipA))
	r.e.Observe(Observation{Channel: policy.IPv6, IP: netip.MustParseAddr("2a01:4f8::1"), Country: "XA"}, r.e.Epoch())
	r.expect(t, Armed)
}

func TestEveryLockedFamilyMustVerify(t *testing.T) {
	r := newRig(noResume)
	v6 := netip.MustParseAddr("2a01:4f8:1:2::1")
	r.lock(t, policy.Candidate{policy.IPv4: {ipA}, policy.IPv6: {v6}})
	r.e.NetworkChange("x")
	r.wait(time.Second)
	r.see(policy.IPv4, ipA)
	r.expect(t, Paused)
	r.see(policy.IPv6, netip.MustParseAddr("2a01:4f8:1:2:abcd::9")) // same /64
	r.expect(t, Armed)
	r.see(policy.IPv6, netip.MustParseAddr("2a01:4f8:1:3::1"))
	r.expect(t, Blocked)
}

func TestStaleOrEmptyApprovalRejected(t *testing.T) {
	r := newRig()
	old := r.e.Epoch()
	r.e.NetworkChange("x")
	if r.e.Lock(one(ipA), nil, old, false, false) == nil {
		t.Fatal("stale lock accepted")
	}
	if r.e.Lock(policy.Candidate{}, nil, r.e.Epoch(), false, false) == nil || r.fw.open {
		t.Fatal("empty lock accepted")
	}
}

func TestFirewallErrorNeverReportsProtected(t *testing.T) {
	r := newRig()
	r.fw.openErr = errors.New("no")
	if r.e.Lock(one(ipA), nil, r.e.Epoch(), false, false) == nil {
		t.Fatal("expected error")
	}
	r.expect(t, Learning)
}

func TestProxy(t *testing.T) {
	r := newRig(noResume)
	r.lock(t, policy.Candidate{policy.IPv4: {ipA}, policy.Proxy: {px}})
	r.e.NetworkChange("x")
	r.wait(time.Second)
	r.see(policy.IPv4, ipA) // proxy cannot answer while closed
	r.expect(t, Armed)
	r.wait(5 * time.Second)
	r.see(policy.IPv4, ipA)
	r.expect(t, Armed)
	r.wait(2 * time.Second) // grace over without proxy proof
	r.expect(t, Paused)
	r.see(policy.IPv4, ipA)
	r.see(policy.Proxy, ipB)
	r.expect(t, Blocked)

	r = newRig()
	if err := r.e.Lock(one(ipA), nil, r.e.Epoch(), true, false); err != nil {
		t.Fatal(err)
	}
	r.see(policy.Proxy, px)
	r.see(policy.Proxy, ipB)
	r.expect(t, Blocked)

	r = newRig()
	r.lock(t, one(ipA))
	r.e.ProxyChange()
	r.expect(t, Blocked)
	r.feed(policy.IPv4, ipA, 20)
	r.expect(t, Blocked)
}

func TestAdapterLock(t *testing.T) {
	r := newRig()
	r.lock(t, one(ipA))
	r.e.NetworkChange("x")
	r.fw.moved = true
	r.wait(time.Second)
	r.see(policy.IPv4, ipA)
	r.expect(t, Blocked)
	r.feed(policy.IPv4, ipA, 10) // adapter still different
	r.expect(t, Blocked)
	r.fw.moved = false // the tunnel came back
	r.feed(policy.IPv4, ipA, 3)
	r.expect(t, Armed)
}

func TestHoldAndRelease(t *testing.T) {
	r := newRig()
	r.lock(t, one(ipA))
	r.e.Hold("test", 15*time.Second)
	r.e.NetworkChange("noise") // must not shorten the hold
	r.wait(5 * time.Second)
	r.see(policy.IPv4, ipA)
	r.expect(t, Paused)
	r.e.Release()
	r.see(policy.IPv4, ipA)
	r.expect(t, Armed)

	r = newRig()
	r.lock(t, one(ipA))
	r.e.Hold("test", 15*time.Second)
	r.expect(t, Paused)
	r.e.Release()
	r.expect(t, Armed)
	r.wait(7 * time.Second) // no proof within the grace period
	r.expect(t, Paused)
}

func TestRearm(t *testing.T) {
	r := newRig()
	r.lock(t, one(ipA))
	n := r.fw.captures
	r.e.Rearm()
	if r.fw.captures != n+1 {
		t.Fatal("adapter not re-read")
	}
	r.expect(t, Armed)
}

// A forbidden IPv6 address must not keep the connection down: IPv6 is blocked
// for everyone else, only our own checks can see it.
func TestBlockedIPv6DoesNotStopRecovery(t *testing.T) {
	r := newRig(blockXA)
	r.lock(t, one(ipA))
	r.see(policy.IPv4, ipB)
	r.expect(t, Blocked)
	v6 := netip.MustParseAddr("2a01:4f8::1")
	for range 6 {
		r.e.Observe(Observation{Channel: policy.IPv6, IP: v6, Country: "XA"}, r.e.Epoch())
		r.see(policy.IPv4, ipA)
		r.wait(time.Second)
	}
	r.expect(t, Armed)
}

// Changing a setting while waiting closed must not make it look open.
func TestSettingChangeWhileWaitingClosed(t *testing.T) {
	r := newRig(blockXA)
	r.see(policy.IPv4, ipX)
	r.e.SetOptions(defaults())
	if _, closed, _ := r.e.Summary(); !closed || r.fw.open {
		t.Fatal("must still be closed")
	}
}

// With a tunnel that cannot work while the gate is closed, a suspicion must not
// close it: nothing could ever be verified again. A bad address still blocks.
func TestSuspicionNeverTrapsAnUnverifiableTunnel(t *testing.T) {
	r := newRig()
	r.lock(t, one(ipA))
	r.fw.trapped = true
	if r.e.Suspect("reset") {
		t.Fatal("paused")
	}
	r.expect(t, Armed)
	r.see(policy.IPv4, ipA)
	r.e.Pulse()
	r.wait(5 * time.Second)
	r.expect(t, Armed)
	r.wait(6 * time.Second) // max_unverified still applies
	r.expect(t, Paused)

	r = newRig()
	r.lock(t, one(ipA))
	r.fw.trapped = true
	r.see(policy.IPv4, ipB)
	r.expect(t, Blocked)
}

func TestWaitingIsAnnouncedOnce(t *testing.T) {
	r := newRig(blockXA)
	r.e.CloseWhileLearning("checking")
	for _, source := range []string{"a", "b", "c", "a"} {
		r.e.Observe(Observation{Channel: policy.IPv4, IP: ipX, Source: source}, r.e.Epoch())
	}
	if len(r.events) != 1 || r.events[0].Kind != EvBlocked {
		t.Fatal(r.events)
	}
}

func TestAcceptedAddressesAreReported(t *testing.T) {
	r := newRig(func(o *Options) { o.Rules.Follow = policy.FollowNetwork })
	var got []netip.Addr
	r.e.OnAccept = func(ip netip.Addr, loc policy.Location) {
		if loc.Country != "DE" {
			t.Error("no location", ip)
		}
		got = append(got, ip)
	}
	r.lock(t, one(ipA))
	r.see(policy.IPv4, ipA2) // a rotation accepted by the follow mode
	r.see(policy.IPv4, ipB)  // refused: not reported
	if len(got) != 2 || got[0] != ipA || got[1] != ipA2 {
		t.Fatal(got)
	}
}

func TestRevoke(t *testing.T) {
	r := newRig()
	r.lock(t, one(ipA))
	if !r.e.Approved(ipA) || r.e.Approved(ipB) {
		t.Fatal("approved")
	}
	r.e.Revoke(ipB)
	r.expect(t, Armed)
	r.e.Revoke(ipA) // the address in use
	r.expect(t, Blocked)
	r.feed(policy.IPv4, ipA, 20)
	r.expect(t, Blocked)
	s := r.e.Snapshot()
	if !s.Closed || s.State != Blocked || s.IP != ipA || s.Location.Country != "DE" {
		t.Fatalf("%+v", s)
	}
}

// A burst of network events while paused must not rewrite the closed gate again
// and again: each rewrite can wait seconds for another program's firewall work.
func TestClosedGateIsNotRewritten(t *testing.T) {
	r := newRig()
	r.lock(t, one(ipA))
	for range 5 {
		r.e.NetworkChange("adapter")
		r.wait(time.Second)
	}
	r.expect(t, Paused)
	if r.fw.closes != 1 {
		t.Fatal("closed", r.fw.closes, "times")
	}
	r.see(policy.IPv4, ipA)
	r.expect(t, Armed)
	r.e.NetworkChange("adapter")
	if r.fw.closes != 2 {
		t.Fatal("a reopened gate must be closed again")
	}
}

// While protection is being removed nothing may touch the firewall again.
func TestStoppedEngineLeavesTheFirewallAlone(t *testing.T) {
	r := newRig()
	r.lock(t, one(ipA))
	r.e.SetStopped(true)
	opens, closes, kills := r.fw.opens, r.fw.closes, r.fw.kills
	r.e.NetworkChange("filters removed")
	r.see(policy.IPv4, ipA)
	r.wait(time.Second)
	r.see(policy.IPv4, ipA)
	r.see(policy.IPv4, ipB)
	r.e.ManualBlock()
	if r.fw.opens != opens || r.fw.closes != closes || r.fw.kills != kills {
		t.Fatal("firewall touched", r.fw.opens-opens, r.fw.closes-closes, r.fw.kills-kills)
	}
	r.e.SetStopped(false) // removal failed: protection goes on
	r.e.ManualBlock()
	if r.fw.closes == closes {
		t.Fatal("not closed after the removal failed")
	}
}

var (
	v6a = netip.MustParseAddr("2a01:4f8:1:2::1")
	v6b = netip.MustParseAddr("2a01:4f8:9:9::1")
)

func dualCandidate() policy.Candidate {
	return policy.Candidate{policy.IPv4: {ipA}, policy.IPv6: {v6a}}
}

// The VPN comes back with the same IPv4 address but a new IPv6 address: the
// Internet reopens, IPv6 stays closed until the approved address returns.
func TestSameIPv4ReturnsWithNewIPv6(t *testing.T) {
	r := newRig()
	r.lock(t, dualCandidate())
	r.see(policy.IPv4, ipB)
	r.expect(t, Blocked)
	for range 6 {
		r.see(policy.IPv4, ipA)
		r.see(policy.IPv6, v6b)
		r.wait(time.Second)
	}
	r.expect(t, Armed)
	if r.fw.v6 {
		t.Fatal("IPv6 must stay closed with an address that was never accepted")
	}
	if !r.e.Snapshot().IPv6Held {
		t.Fatal("not reported")
	}
	r.see(policy.IPv6, v6b) // still the other address: nothing happens
	r.expect(t, Armed)
	r.feed(policy.IPv4, ipA, 30) // no freshness is demanded from a closed family
	r.expect(t, Armed)
	r.see(policy.IPv6, v6a)
	r.expect(t, Armed)
	if !r.fw.v6 || r.e.Snapshot().IPv6Held {
		t.Fatal("IPv6 not reopened")
	}
	r.see(policy.IPv6, v6b) // and a change blocks again
	r.expect(t, Blocked)
}

func TestSameIPv4ReturnsWithoutIPv6(t *testing.T) {
	r := newRig()
	r.lock(t, dualCandidate())
	r.see(policy.IPv4, ipB)
	r.feed(policy.IPv4, ipA, 4)
	r.expect(t, Blocked) // IPv6 may only be slow
	r.feed(policy.IPv4, ipA, 4)
	r.expect(t, Armed)
	if r.fw.v6 {
		t.Fatal("IPv6 open without proof")
	}
}

func TestPausedDoesNotWaitForeverForIPv6(t *testing.T) {
	r := newRig()
	r.lock(t, dualCandidate())
	r.e.NetworkChange("x")
	r.feed(policy.IPv4, ipA, 4)
	r.expect(t, Paused)
	r.feed(policy.IPv4, ipA, 3)
	r.expect(t, Armed)
	if r.fw.v6 {
		t.Fatal("IPv6 open without proof")
	}
}

func TestAlwaysAllowedCountry(t *testing.T) {
	allowNL := func(o *Options) { o.Rules.AllowCountries = []string{"NL"} }
	r := newRig(allowNL)
	r.lock(t, one(ipA))
	r.see(policy.IPv4, ipB) // NL: stays open
	r.expect(t, Armed)
	r.see(policy.IPv4, ipA3) // DE, never approved
	r.expect(t, Blocked)
	r.feed(policy.IPv4, ipB, 6)
	r.expect(t, Armed)

	// taking the country away applies at once
	r.see(policy.IPv4, ipB)
	r.e.SetOptions(defaults())
	r.expect(t, Blocked)

	// a blocked country or range always wins
	r = newRig(allowNL, func(o *Options) { o.Rules.BlockRanges = []netip.Prefix{netip.MustParsePrefix("9.9.9.0/24")} })
	r.lock(t, one(ipA))
	r.see(policy.IPv4, ipB)
	r.expect(t, Blocked)
}

func TestRestoreReopensOnlyOnTheRememberedAddress(t *testing.T) {
	first := newRig()
	first.lock(t, dualCandidate())
	m, ok := first.e.Memory()
	if !ok || m.Manual {
		t.Fatal(m, ok)
	}

	r := newRig()
	r.fw.open = true // after a reboot traffic flows until the gate is closed
	if !r.e.Restore(m, false, "starting with Windows") {
		t.Fatal("not restored")
	}
	r.expect(t, Blocked)
	r.feed(policy.IPv4, ipB, 20) // the real address before the VPN connects
	r.expect(t, Blocked)
	captures := r.fw.captures
	r.feed(policy.IPv4, ipA, 8)
	r.expect(t, Armed)
	if r.fw.captures != captures+1 {
		t.Fatal("adapter not read again")
	}
}

func TestRestoreKeepsAManualBlock(t *testing.T) {
	first := newRig()
	first.lock(t, one(ipA))
	first.e.ManualBlock()
	m, ok := first.e.Memory()
	if !ok || !m.Manual {
		t.Fatal(m, ok)
	}
	r := newRig()
	r.e.Restore(m, false, "x")
	r.feed(policy.IPv4, ipA, 20)
	r.expect(t, Blocked)
}

func TestRestoreWithNothingToWaitFor(t *testing.T) {
	r := newRig()
	if r.e.Restore(Memory{}, false, "x") || r.e.State() != Learning {
		t.Fatal("restored from nothing")
	}
	r = newRig(func(o *Options) { o.Rules.AllowCountries = []string{"NL"} })
	if !r.e.Restore(Memory{}, false, "x") {
		t.Fatal("an allowed country is something to wait for")
	}
	r.feed(policy.IPv4, ipA, 20)
	r.expect(t, Blocked)
	r.feed(policy.IPv4, ipB, 8)
	r.expect(t, Armed)
}
