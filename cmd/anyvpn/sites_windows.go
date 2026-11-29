package main

/*
#include <stdlib.h>
#include "native.h"
*/
import "C"

// Protected sites: domains that open only while protection is on and the address
// is accepted. While they are blocked
//   - their names point to this computer in the hosts file,
//   - a Windows name resolution rule covers every subdomain,
//   - their addresses are blocked in the firewall, which ends the connections a
//     browser already has and stops what it still remembers,
//   - they are excepted from the system proxy, so that a proxy cannot fetch them.
// All of it stays when the program is closed. As long as sites are listed,
// browser policies also keep browsers on the Windows name resolution, because a
// browser with its own encrypted DNS would not see the rule for subdomains.

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"anyvpn/internal/config"
	"anyvpn/internal/detect"
	"anyvpn/internal/engine"
	"anyvpn/internal/sites"
)

const (
	ruleComment = "AnyVPN Kill Switch" // marks our name resolution rule
	stateValue  = "ProtectedSites"
	verifyEvery = 5 * time.Second
)

// siteState records what was changed in Windows, so that any copy of the program
// can undo it later. It lives in the machine registry.
type siteState struct {
	Hosts    bool     `json:"hosts,omitempty"`    // our lines are in the hosts file
	Rules    []string `json:"rules,omitempty"`    // domains the name resolution rule may cover
	RulesOK  bool     `json:"rulesOk,omitempty"`  // and writing it succeeded
	Bypass   []string `json:"bypass,omitempty"`   // proxy exceptions added by us
	Browsers []string `json:"browsers,omitempty"` // browser policy values added by us

	IPs     sites.Seen `json:"ips,omitempty"`     // addresses the sites were seen at
	CutFrom int64      `json:"cutFrom,omitempty"` // since when they are blocked
	CutFor  string     `json:"cutFor,omitempty"`  // and which sites that was
	CutDone bool       `json:"cutDone,omitempty"` // their addresses were asked for since
}

// clean reports that nothing is blocked. The browser policies are separate: they
// stay while sites are listed, also while the sites are open.
func (s siteState) clean() bool { return !s.Hosts && len(s.Rules) == 0 && len(s.Bypass) == 0 }

// winRegistry is the machine registry, for the browser policies.
type winRegistry struct{}

func (winRegistry) Read(key, name string) (string, bool) {
	var found C.int
	value := cText(1024, func(p *C.char, n C.int) { found = C.sys_policy_get(wstr(key), wstr(name), p, n) })
	return value, found != 0
}

func (winRegistry) Write(s sites.Setting) error {
	if C.sys_policy_set(wstr(s.Key), wstr(s.Name), wstr(s.Text), C.uint32_t(s.Number)) == 0 {
		return fmt.Errorf("the %s policy could not be written", s.Browser)
	}
	return nil
}

func (winRegistry) Delete(key, name string) error {
	if C.sys_policy_delete(wstr(key), wstr(name)) == 0 {
		return fmt.Errorf("a browser policy could not be removed: %s\\%s", key, name)
	}
	return nil
}

// browserPolicies keeps browsers on the Windows name resolution (listed true) or
// takes back what was set for that.
func browserPolicies(listed bool) error {
	s := loadSiteState()
	if listed {
		conflicts, err := sites.Enforce(winRegistry{}, s.Browsers, func(id string) {
			s.Browsers = append(s.Browsers, id)
			saveSiteState(s) // recorded first, so that it can always be undone
		})
		if err == nil && len(conflicts) > 0 {
			err = fmt.Errorf("%s has its own DNS policy: add subdomains separately for it", strings.Join(conflicts, ", "))
		}
		return err
	}
	if len(s.Browsers) == 0 {
		return nil
	}
	left, err := sites.Release(winRegistry{}, s.Browsers)
	s.Browsers = left
	saveSiteState(s)
	return err
}

func stateText() string {
	return cText(32*1024, func(p *C.char, n C.int) { C.sys_state_get(wstr(stateValue), p, n) })
}

func loadSiteState() siteState {
	var s siteState
	if text := stateText(); text != "" {
		json.Unmarshal([]byte(text), &s)
	}
	return s
}

func saveSiteState(s siteState) {
	text := ""
	if !s.clean() || len(s.Browsers) > 0 || len(s.IPs) > 0 || s.CutFrom != 0 {
		b, _ := json.Marshal(s)
		text = string(b)
	}
	if text != stateText() {
		C.sys_state_set(wstr(stateValue), wstr(text))
	}
}

func hostsPath() string {
	return filepath.Join(os.Getenv("SystemRoot"), "System32", "drivers", "etc", "hosts")
}

// Where the names of blocked sites point.
const (
	toNowhere  = iota // the program is not running
	toListener        // our listener, which learns the site from the connection
	toOwn             // an address per site, seen in the table of connections
)

func pointTo(mode int) func(int) string {
	return func(i int) string {
		switch mode {
		case toListener:
			return sites.Sink
		case toOwn:
			return sites.Address(i).String()
		}
		return sites.Nowhere
	}
}

// writeHosts puts the lines of domains in the hosts file, or takes ours out. It
// reports whether the file changed.
func writeHosts(domains []string, mode int) (bool, error) {
	old, err := os.ReadFile(hostsPath())
	if err != nil && !os.IsNotExist(err) {
		return false, err
	}
	next := sites.WithBlock(string(old), domains, pointTo(mode))
	if next == string(old) {
		return false, nil
	}
	return true, os.WriteFile(hostsPath(), []byte(next), 0o644)
}

// setNameRule replaces the name resolution rule that covers all subdomains. The
// domains were validated, so they cannot break out of the quotes.
func setNameRule(domains []string) error {
	script := "$ErrorActionPreference='Stop'; Get-DnsClientNrptRule | Where-Object { $_.Comment -eq '" + ruleComment +
		"' } | Remove-DnsClientNrptRule -Force"
	if len(domains) > 0 {
		var names []string
		for _, d := range domains {
			names = append(names, "'"+d+"'", "'."+d+"'")
		}
		script += "; Add-DnsClientNrptRule -Namespace " + strings.Join(names, ",") + " -NameServers '" + sites.Sink +
			"' -Comment '" + ruleComment + "' | Out-Null"
	}
	out, err := hidden(`WindowsPowerShell\v1.0\powershell.exe`, "-NoProfile", "-NonInteractive", "-Command", script)
	if err != nil {
		return fmt.Errorf("name resolution rule: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

// proxyOverride reads the exception list of the system proxy. configured reports
// whether a proxy server is set at all.
func proxyOverride() (list string, configured bool) {
	var has C.int
	list = cText(32*1024, func(p *C.char, n C.int) { C.sys_proxy_override_get(p, n, &has) })
	return list, has != 0
}

func setProxyOverride(list string) error {
	if C.sys_proxy_override_set(wstr(list)) == 0 {
		return errors.New("the proxy exception list could not be written")
	}
	return nil
}

// webBrowsers are never excepted from a site block, even when the user listed one
// of them as a VPN program.
var webBrowsers = []string{"chrome.exe", "msedge.exe", "brave.exe", "firefox.exe", "opera.exe", "vivaldi.exe",
	"chromium.exe", "librewolf.exe", "waterfox.exe", "iexplore.exe", "msedgewebview2.exe"}

// resetAddresses ends the TCP connections already open to these addresses.
func resetAddresses(ips []netip.Addr) {
	var v4 []C.uint32_t
	for _, a := range ips {
		if a.Is4() {
			b := a.As4()
			v4 = append(v4, C.uint32_t(binary.BigEndian.Uint32(b[:])))
		}
	}
	if len(v4) > 0 {
		C.wf_kill_remote(&v4[0], C.int(len(v4)))
	}
}

// runningBrowsers are the program files of the web browsers that are running.
func runningBrowsers() []string {
	names, free := wlist(webBrowsers)
	defer free()
	out := lines(cText(64*1024, func(p *C.char, n C.int) { C.sys_paths_of(names, C.int(len(webBrowsers)), p, n) }))
	slices.Sort(out)
	return slices.Compact(out)
}

// blockAddresses replaces the firewall block of site addresses; with nothing to
// block it removes it. The programs in exempt keep access; those in quic also
// lose UDP port 443.
func blockAddresses(ips []netip.Addr, exempt, quic []string) error {
	var v4 []C.uint32_t
	var v6 []C.uint8_t
	for _, a := range ips {
		if a.Is4() {
			b := a.As4()
			v4 = append(v4, C.uint32_t(binary.BigEndian.Uint32(b[:])))
			continue
		}
		for _, x := range a.As16() {
			v6 = append(v6, C.uint8_t(x))
		}
	}
	var p4 *C.uint32_t
	var p6 *C.uint8_t
	if len(v4) > 0 {
		p4 = &v4[0]
	}
	if len(v6) > 0 {
		p6 = &v6[0]
	}
	arr, free := wlist(exempt)
	defer free()
	browsers, freeBrowsers := wlist(quic)
	defer freeBrowsers()
	return wfErr(C.wf_site_cut(p4, C.int(len(v4)), p6, C.int(len(v6)/16), arr, C.int(len(exempt)), browsers, C.int(len(quic))))
}

// siteBlocker brings Windows into the wanted state.
type siteBlocker struct {
	mu      sync.Mutex
	log     func(string, ...any)
	applied string
	checked time.Time
	// read without mu: changing Windows can take seconds and the window must not wait
	problem atomic.Pointer[string]
	ruleAt  time.Time // last attempt to write the name resolution rule
	ruleFor string    // and for which domains

	// set by the running program
	lookup func(context.Context, string) []netip.Addr // addresses past the hosts file
	asn    func(netip.Addr) uint32
	exempt func() []string     // VPN programs, which keep access to the addresses
	keep   func() []netip.Addr // never blocked: the DNS servers of this computer

	cutKey    string      // what the address block in this process holds
	resolving bool        // the addresses are being asked for
	namesFail atomic.Bool // Windows was seen to still resolve a blocked name
	checkedAt time.Time   // last look at that
}

// addresses asks for the addresses of names, a few at a time.
func (b *siteBlocker) addresses(names []string) []netip.Addr {
	if b.lookup == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	var mu sync.Mutex
	var wg sync.WaitGroup
	var out []netip.Addr
	slots := make(chan struct{}, 16)
	for _, name := range names {
		wg.Add(1)
		slots <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			ips := b.lookup(ctx, name)
			mu.Lock()
			out = append(out, ips...)
			mu.Unlock()
		}()
	}
	wg.Wait()
	return out
}

// collect remembers where the sites are while they are open, so that the same
// addresses can be blocked the moment protection ends.
func (b *siteBlocker) collect(domains []string) {
	var names []string
	for _, d := range domains {
		names = append(names, d, "www."+d)
	}
	ips := b.addresses(names)
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(ips) == 0 {
		return
	}
	s := loadSiteState()
	if s.IPs == nil {
		s.IPs = sites.Seen{}
	}
	s.IPs.Add(ips, time.Now())
	s.IPs.Trim(time.Now())
	saveSiteState(s)
}

// resolve asks for the addresses of sites that were just blocked and adds them
// to the block.
func (b *siteBlocker) resolve(domains []string) {
	var names []string
	for _, d := range domains {
		names = append(names, sites.AddressNames(d)...)
	}
	ips := b.addresses(names)

	b.mu.Lock()
	defer b.mu.Unlock()
	b.resolving = false
	s := loadSiteState()
	if s.CutFrom == 0 || s.CutFor != strings.Join(domains, ",") {
		return // opened again, or other sites by now
	}
	if s.IPs == nil {
		s.IPs = sites.Seen{}
	}
	s.IPs.Add(ips, time.Now())
	s.IPs.Trim(time.Now())
	s.CutDone = true
	saveSiteState(s)
	if err := b.cut(s); err != nil {
		b.log("protected sites: %v", err)
		return
	}
	resetAddresses(s.IPs.Addresses())
	b.log("protected sites: %d address(es) of them are blocked too", len(s.IPs))
}

// cut blocks the addresses of the sites. The caller holds mu.
func (b *siteBlocker) cut(s siteState) error {
	since := time.Since(time.Unix(s.CutFrom, 0))
	asn := b.asn
	if asn == nil {
		asn = func(netip.Addr) uint32 { return 0 }
	}
	list := s.IPs.Cut(since, !b.namesFail.Load(), asn)
	if b.keep != nil {
		// without its DNS server nothing at all would work
		keep := b.keep()
		list = slices.DeleteFunc(list, func(a netip.Addr) bool { return slices.Contains(keep, a) })
	}
	var quic []string
	if since < sites.QuicPause {
		quic = runningBrowsers()
	}
	var exempt []string
	if b.exempt != nil {
		exempt = b.exempt()
	}
	key := fmt.Sprint(list, quic, exempt)
	if key == b.cutKey {
		return nil
	}
	if err := blockAddresses(list, exempt, quic); err != nil {
		return fmt.Errorf("the addresses of the sites could not be blocked: %w", err)
	}
	b.cutKey = key
	return nil
}

// uncut removes the block of the addresses. The caller holds mu.
func (b *siteBlocker) uncut() error {
	if b.cutKey == "" {
		return nil
	}
	if err := blockAddresses(nil, nil, nil); err != nil {
		return err
	}
	b.cutKey = ""
	return nil
}

// checkNames looks at what Windows now answers for the blocked names. Anything
// public means the name block did not take effect on this computer.
func (b *siteBlocker) checkNames(domains []string) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	var wrong []string
	answered := 0
	for i, d := range domains {
		if i == 5 {
			break
		}
		for _, name := range []string{d, "www." + d} {
			ips, _ := net.DefaultResolver.LookupNetIP(ctx, "ip", name)
			answered += len(ips)
			for _, a := range ips {
				if detect.Public(a.Unmap()) {
					wrong = append(wrong, name+" -> "+a.String())
					break
				}
			}
		}
	}
	if answered == 0 {
		return // nothing can be looked up at the moment: no news
	}
	if len(wrong) > 0 && !b.namesFail.Swap(true) {
		b.log("protected sites: Windows still resolves %s; their addresses stay blocked", strings.Join(wrong, ", "))
	}
	if len(wrong) == 0 && b.namesFail.Swap(false) {
		b.log("protected sites: names are blocked as expected again")
	}
}

// apply blocks the domains (pointing them as mode says) or, with block false,
// opens them.
// quick leaves out the slow name resolution rule: used while Windows shuts down.
// browsers asks for the policies that make the block cover every subdomain.
func (b *siteBlocker) apply(block bool, domains []string, mode int, quick, browsers bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(domains) == 0 {
		block = false
	}
	key := fmt.Sprint(block, domains, mode, browsers)
	if key == b.applied && !quick && time.Since(b.checked) < verifyEvery {
		return
	}
	changed := key != b.applied
	var err, policy error
	if len(domains) == 0 && !quick {
		if s := loadSiteState(); len(s.IPs) > 0 {
			s.IPs = nil
			saveSiteState(s)
		}
	}
	if !quick {
		policy = browserPolicies(browsers && len(domains) > 0)
	}
	if block {
		err = b.block(domains, mode, quick)
	} else {
		err = b.open(quick)
	}
	if err == nil {
		err = policy
	}
	b.applied, b.checked = key, time.Now()
	text := ""
	if err != nil {
		text = err.Error()
	}
	if text != b.lastProblem() && text != "" {
		b.log("protected sites: %s", text)
	}
	b.problem.Store(&text)
	if changed && len(domains) > 0 {
		b.log("protected sites: %s", map[bool]string{true: "blocked", false: "open"}[block])
	}
}

func (b *siteBlocker) block(domains []string, mode int, quick bool) error {
	s := loadSiteState()
	if s.IPs == nil {
		s.IPs = sites.Seen{}
	}
	// just blocked, or other sites than before
	fresh := s.CutFrom == 0 || s.CutFor != strings.Join(domains, ",")
	if fresh {
		s.CutFrom, s.CutFor, s.CutDone = time.Now().Unix(), strings.Join(domains, ","), false
	}
	s.Hosts = true
	saveSiteState(s) // recorded first, so that it can always be undone

	// The addresses first, on their own: this ends the connections already open
	// and holds even if the names cannot be blocked.
	var cutErr error
	if !quick {
		if cutErr = b.cut(s); cutErr == nil && fresh {
			resetAddresses(s.IPs.Addresses())
		}
		if !s.CutDone && !b.resolving && b.lookup != nil {
			b.resolving = true
			go b.resolve(slices.Clone(domains))
		}
	}

	changed, err := writeHosts(domains, mode)
	if err != nil {
		// without the hosts lines a proxy exception would connect the sites directly
		if e := dropBypass(&s); e != nil {
			b.log("protected sites: %v", e)
		}
		return fmt.Errorf("the hosts file cannot be written (a security program may protect it): %w", err)
	}

	// The proxy exception goes in only after the hosts lines: a browser told to
	// skip the proxy must find the site blocked.
	if list, configured := proxyOverride(); configured || len(s.Bypass) > 0 {
		kept := sites.WithoutBypass(list, s.Bypass)
		next, added := sites.WithBypass(kept, domains)
		s.Bypass = added
		saveSiteState(s)
		if next != list {
			if e := setProxyOverride(next); e != nil {
				return e
			}
			changed = true
		}
	}

	if !quick && !(s.RulesOK && slices.Equal(s.Rules, domains)) {
		// a failing rule is not tried again every few seconds
		if key := strings.Join(domains, ","); key != b.ruleFor || time.Since(b.ruleAt) > 5*time.Minute {
			b.ruleFor, b.ruleAt = key, time.Now()
			s.Rules, s.RulesOK = slices.Clone(domains), false
			saveSiteState(s)
			if e := setNameRule(domains); e != nil {
				err = e
			} else {
				s.RulesOK = true
				saveSiteState(s)
				changed = true
			}
		} else {
			err = errors.New("the rule for subdomains could not be written; the listed names are blocked")
		}
	}
	if changed {
		hidden("ipconfig.exe", "/flushdns")
	}
	if quick {
		return err
	}

	if cutErr != nil {
		err = cutErr
	}
	if fresh || time.Since(b.checkedAt) > time.Minute {
		b.checkedAt = time.Now()
		go b.checkNames(domains)
	}
	return err
}

func (b *siteBlocker) open(quick bool) error {
	if err := b.uncut(); err != nil {
		return err
	}
	s := loadSiteState()
	if s.CutFrom != 0 {
		s.CutFrom, s.CutFor = 0, ""
		saveSiteState(s)
	}
	if s.clean() {
		return nil
	}
	// The proxy exception comes out first. If that fails the sites stay blocked:
	// without the hosts lines the exception would connect them directly.
	if err := dropBypass(&s); err != nil {
		return err
	}
	if _, err := writeHosts(nil, toNowhere); err != nil {
		return fmt.Errorf("the hosts file cannot be written: %w", err)
	}
	s.Hosts = false
	saveSiteState(s)
	if len(s.Rules) > 0 && !quick {
		if err := setNameRule(nil); err != nil {
			return err
		}
		s.Rules, s.RulesOK = nil, false
		saveSiteState(s)
		b.ruleFor = ""
	}
	hidden("ipconfig.exe", "/flushdns")
	return nil
}

// dropBypass takes our proxy exceptions out again.
func dropBypass(s *siteState) error {
	if len(s.Bypass) == 0 {
		return nil
	}
	list, _ := proxyOverride()
	if err := setProxyOverride(sites.WithoutBypass(list, s.Bypass)); err != nil {
		return err
	}
	s.Bypass = nil
	saveSiteState(*s)
	return nil
}

// lastProblem is why the last change did not fully work, or "".
func (b *siteBlocker) lastProblem() string {
	if p := b.problem.Load(); p != nil {
		return *p
	}
	return ""
}

// removeSites takes out every change made for protected sites.
func removeSites() error {
	b := &siteBlocker{log: func(string, ...any) {}}
	if err := browserPolicies(false); err != nil {
		return err
	}
	if err := b.open(false); err != nil {
		return err
	}
	s := loadSiteState()
	s.IPs = nil
	saveSiteState(s)
	setNameRule(nil) // also a rule whose record was lost
	_, err := writeHosts(nil, toNowhere)
	return err
}

// ---------------------------------------------------------------------------
// the part that belongs to the running program

type siteWatch struct {
	blocker siteBlocker
	ready   sync.Once
	once    sync.Once
	mode    int // where blocked names point while we run; set by listen

	mu   sync.Mutex
	told map[string]time.Time
}

// listen prepares noticing visits to blocked sites.
func (d *daemon) listen() {
	d.sites.once.Do(func() {
		secure, err := net.Listen("tcp4", sites.Sink+":443")
		if err == nil {
			s := &sites.Server{OnVisit: d.tellSite, Page: blockedPage}
			go s.Serve(secure)
			if plain, err := net.Listen("tcp4", sites.Sink+":80"); err == nil {
				go s.Serve(plain)
			}
			d.sites.mode = toListener
		} else {
			d.logf("another program holds the web ports; visits to protected sites are read from the connection table (%v)", err)
			d.sites.mode = toOwn
			go d.watchSiteConnections()
		}
		// answers for the subdomains that the name resolution rule sends here
		mode := d.sites.mode
		if c, err := net.ListenPacket("udp4", sites.Sink+":53"); err == nil {
			go sites.ServeDNS(c, func(name string) netip.Addr {
				if mode == toOwn {
					domains := d.snap.Load().Sites
					if domain, ok := sites.Match(name, domains); ok {
						return sites.Address(slices.Index(domains, domain))
					}
				}
				return netip.MustParseAddr(sites.Sink)
			})
		} else {
			d.logf("protected sites: subdomains cannot be answered here: %v", err)
		}
	})
}

// watchSiteConnections notices visits while another program owns the web ports.
func (d *daemon) watchSiteConnections() {
	var ips [256]C.uint32_t
	var ports [256]C.uint16_t
	seen := map[uint64]time.Time{}
	for range time.Tick(time.Second) {
		n := int(C.net_site_visits(&ips[0], &ports[0], C.int(len(ips))))
		domains := d.snap.Load().Sites
		now := time.Now()
		for i := 0; i < n; i++ {
			key := uint64(ips[i])<<16 | uint64(ports[i])
			_, old := seen[key]
			seen[key] = now
			if old {
				continue
			}
			var b [4]byte
			binary.BigEndian.PutUint32(b[:], uint32(ips[i]))
			if at, ok := sites.Index(netip.AddrFrom4(b)); ok && at < len(domains) {
				d.tellSite(domains[at])
			}
		}
		for k, at := range seen {
			if now.Sub(at) > 5*time.Minute {
				delete(seen, k)
			}
		}
	}
}

// siteLoop keeps the protected sites blocked or open as the state demands.
func (d *daemon) siteLoop() {
	d.prepareSites()
	var collected time.Time
	var collectedFor string
	var pausedSince time.Time
	for range time.Tick(300 * time.Millisecond) {
		if d.quit.Load() || d.ending.Load() {
			continue
		}
		domains := d.snap.Load().Sites
		block := len(domains) > 0
		if block && !d.standby {
			st := d.eng.State()
			if st != engine.Paused {
				pausedSince = time.Time{}
				block = st != engine.Armed
			} else {
				// a short pause closes the whole Internet anyway
				if pausedSince.IsZero() {
					pausedSince = time.Now()
				}
				if time.Since(pausedSince) < 5*time.Second {
					continue
				}
			}
		}
		if len(domains) > 0 {
			d.listen()
		}
		d.sites.blocker.apply(block, domains, d.sites.mode, false, d.snap.Load().BrowserDNS)
		// while open, note where the sites are now
		if key := strings.Join(domains, ","); !block && len(domains) > 0 && (key != collectedFor || time.Since(collected) > 30*time.Second) {
			collected, collectedFor = time.Now(), key
			go d.sites.blocker.collect(domains)
		}
	}
}

// prepareSites gives the site blocker what it needs from the running program.
func (d *daemon) prepareSites() {
	d.sites.ready.Do(func() {
		b := &d.sites.blocker
		b.log = d.logf
		if d.prober != nil {
			b.lookup = d.prober.Addresses
		}
		b.asn = func(a netip.Addr) uint32 { return d.db.Locate(a).ASN }
		b.keep = dnsServers
		b.exempt = func() []string {
			return slices.DeleteFunc(slices.Clone(d.snap.Load().Allow), func(p string) bool {
				return slices.Contains(webBrowsers, strings.ToLower(filepath.Base(p)))
			})
		}
	})
}

// closeSites blocks the protected sites before the program ends.
func (d *daemon) closeSites(quick bool) {
	if domains := d.snap.Load().Sites; len(domains) > 0 {
		d.prepareSites()
		d.sites.blocker.apply(true, domains, toNowhere, quick, d.snap.Load().BrowserDNS)
	}
}

func blockedPage(host string) string {
	return "<!doctype html><meta charset=utf-8><title>Blocked by AnyVPN Kill Switch</title>" +
		"<body style=\"font:16px Segoe UI,sans-serif;max-width:34em;margin:15vh auto;padding:0 1em\">" +
		"<h1 style=\"color:#b91c1c\">This site is protected</h1><p><b>" + htmlText(host) + "</b> opens only while " +
		"AnyVPN Kill Switch is fully on and shows <b>Protected</b>.</p><p>Turn protection on, then reload the page.</p>"
}

func htmlText(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;").Replace(s)
}

// tellSite explains why a protected site does not open.
func (d *daemon) tellSite(host string) {
	domain, ok := sites.Match(host, d.snap.Load().Sites)
	if !ok || d.guardedOnline() {
		return
	}
	d.sites.mu.Lock()
	// programs ask for popular sites all the time: do not repeat soon
	recent := time.Since(d.sites.told[domain]) < 5*time.Minute
	if d.sites.told == nil {
		d.sites.told = map[string]time.Time{}
	}
	if !recent {
		d.sites.told[domain] = time.Now()
	}
	d.sites.mu.Unlock()
	if recent {
		return
	}
	d.logf("protected site %s was asked for without protection: blocked", domain)
	d.explain("Site blocked: "+domain,
		domain+" is a protected site.\n\nIt opens only while AnyVPN Kill Switch is fully on and shows Protected.")
}

func (d *daemon) siteCmd(r request) (string, error) {
	list := slices.Clone(d.cfg.Sites)
	arg := strings.TrimSpace(r.Arg)
	var notes []string
	switch r.Cmd {
	case "site-add":
		domains, err := sites.Parse(arg)
		if err != nil {
			return "", err
		}
		for _, domain := range domains {
			next, covered := sites.Add(list, domain)
			if covered != "" {
				if covered != domain {
					notes = append(notes, domain+" is already covered by "+covered+".")
				}
				continue
			}
			if len(next) > sites.Max {
				return "", fmt.Errorf("at most %d sites can be protected", sites.Max)
			}
			list = next
		}
	case "site-remove":
		if n, err := strconv.Atoi(arg); err == nil && n >= 1 && n <= len(list) {
			list = slices.Delete(list, n-1, n)
		} else if domain, err := sites.Normalize(arg); err == nil && slices.Contains(list, domain) {
			list = slices.DeleteFunc(list, func(s string) bool { return s == domain })
		} else {
			return "", errors.New("give the domain or its number shown by 'site list'")
		}
	}
	if r.Cmd != "site-list" {
		if err := d.change(func(c *config.Config) { c.Sites = list }); err != nil {
			return "", err
		}
		d.logf("protected sites: %d", len(list))
	}
	if len(list) == 0 {
		return "No protected sites.", nil
	}
	var b strings.Builder
	for _, n := range notes {
		b.WriteString(n + "\n")
	}
	b.WriteString("Open only while protected (with their subdomains):\n")
	for i, s := range list {
		fmt.Fprintf(&b, "  %d. %s\n", i+1, s)
	}
	return b.String(), nil
}
