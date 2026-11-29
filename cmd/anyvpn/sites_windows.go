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
	if !s.clean() || len(s.Browsers) > 0 {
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

// resetSiteConnections ends connections that are already open to the sites.
// Other sites on the same servers just connect again.
func resetSiteConnections(domains []string) {
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	var mu sync.Mutex
	var found []C.uint32_t
	var wg sync.WaitGroup
	for _, d := range domains {
		for _, name := range []string{d, "www." + d} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				ips, _ := net.DefaultResolver.LookupNetIP(ctx, "ip4", name)
				mu.Lock()
				defer mu.Unlock()
				for _, a := range ips {
					if a = a.Unmap(); a.Is4() && !a.IsLoopback() && !a.IsUnspecified() {
						b := a.As4()
						found = append(found, C.uint32_t(binary.BigEndian.Uint32(b[:])))
					}
				}
			}()
		}
	}
	wg.Wait()
	if len(found) > 0 {
		C.wf_kill_remote(&found[0], C.int(len(found)))
	}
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
	if !s.Hosts && !quick {
		resetSiteConnections(domains) // before their names stop resolving
	}
	s.Hosts = true
	saveSiteState(s) // recorded first, so that it can always be undone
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
	return err
}

func (b *siteBlocker) open(quick bool) error {
	s := loadSiteState()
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
	setNameRule(nil) // also a rule whose record was lost
	_, err := writeHosts(nil, toNowhere)
	return err
}

// ---------------------------------------------------------------------------
// the part that belongs to the running program

type siteWatch struct {
	blocker siteBlocker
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
	d.sites.blocker.log = d.logf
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
	}
}

// closeSites blocks the protected sites before the program ends.
func (d *daemon) closeSites(quick bool) {
	if domains := d.snap.Load().Sites; len(domains) > 0 {
		d.sites.blocker.log = d.logf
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
	recent := time.Since(d.sites.told[domain]) < 30*time.Second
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
	switch r.Cmd {
	case "site-add":
		domain, err := sites.Normalize(arg)
		if err != nil {
			return "", err
		}
		if host, needed := sites.Needed(domain, d.cfg.CheckHosts()); needed {
			return "", fmt.Errorf("%s cannot be protected: the address checks need %s.\nProtect a more specific name, "+
				"or change the services in anyvpn.ini", domain, host)
		}
		if slices.Contains(list, domain) {
			break
		}
		if len(list) >= sites.Max {
			return "", fmt.Errorf("at most %d sites can be protected", sites.Max)
		}
		list = append(list, domain)
		slices.Sort(list)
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
	b.WriteString("Open only while protected (with their subdomains):\n")
	for i, s := range list {
		fmt.Fprintf(&b, "  %d. %s\n", i+1, s)
	}
	return b.String(), nil
}
