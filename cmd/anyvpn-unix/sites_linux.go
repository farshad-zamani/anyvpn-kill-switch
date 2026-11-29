package main

// Protected sites on Linux. With systemd-resolved the protected domains get a
// DNS server of their own (the program), which also covers their subdomains and
// stays blocking when the program ends. Elsewhere the queries to the servers of
// /etc/resolv.conf are redirected to the program while the sites are blocked.

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"anyvpn/internal/nft"
	"anyvpn/internal/sites"
	"anyvpn/internal/unixnet"
)

const (
	redirectPort = 5453 // not 5353, which is multicast DNS
	dropInFile   = "/etc/systemd/resolved.conf.d/anyvpn.conf"
	dropInHeader = "# Written by AnyVPN Kill Switch: lookups of protected sites go to the program.\n"
)

type linuxSites struct {
	p *linux

	mu       sync.Mutex
	redirect bool // queries are redirected to the program now
}

func (s *linuxSites) HostsFile() string { return "/etc/hosts" }
func (s *linuxSites) Prepare() error    { return nil } // all of 127.0.0.0/8 is this computer

func (s *linuxSites) Listen() []string {
	return []string{sites.Sink + ":53", "127.0.0.1:5453", "[::1]:5453"}
}

// servers are those of /etc/resolv.conf, which programs ask.
func (s *linuxSites) servers() []netip.Addr {
	return slices.DeleteFunc(resolvConf("/etc/resolv.conf"), func(a netip.Addr) bool { return a.String() == sites.Sink })
}

func (s *linuxSites) Forward() []netip.AddrPort {
	s.mu.Lock()
	redirect := s.redirect
	s.mu.Unlock()
	if !redirect {
		return nil // systemd-resolved asks its own servers for other names
	}
	var out []netip.AddrPort
	for _, a := range s.servers() {
		out = append(out, netip.AddrPortFrom(a, 53))
	}
	return out
}

// resolved reports whether systemd-resolved can be given the protected domains
// without changing where anything else is looked up: it runs, its interfaces
// have servers, and none are set for the whole system.
func resolved() bool {
	if _, err := output("systemctl", "is-active", "--quiet", "systemd-resolved"); err != nil {
		return false
	}
	out, err := output("resolvectl", "dns")
	if err != nil {
		return false
	}
	global, links := unixnet.ResolvedDNS(out, netip.MustParseAddr(sites.Sink))
	return len(global) == 0 && links
}

func restartResolved() error {
	_, err := output("systemctl", "restart", "systemd-resolved")
	return err
}

func removeDropIn() error {
	b, err := os.ReadFile(dropInFile)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !strings.HasPrefix(string(b), dropInHeader) {
		return nil
	}
	if err := os.Remove(dropInFile); err != nil {
		return err
	}
	return restartResolved()
}

func (s *linuxSites) setRedirect(on bool) error {
	s.mu.Lock()
	was := s.redirect
	s.redirect = on
	s.mu.Unlock()
	if on {
		return nftApply(nft.Redirect(s.servers(), redirectPort))
	}
	if !was {
		// one may be left from an earlier run
		if _, err := output("nft", "list", "table", "inet", nft.DNSTable); err != nil {
			return nil
		}
	}
	return nftApply(nft.Delete(nft.DNSTable))
}

func (s *linuxSites) Route(domains []string) error {
	if !resolved() {
		if err := removeDropIn(); err != nil {
			return err
		}
		return s.setRedirect(true)
	}
	if err := s.setRedirect(false); err != nil {
		return err
	}
	var routed []string
	for _, d := range domains {
		routed = append(routed, "~"+d)
	}
	content := dropInHeader + "[Resolve]\nDNS=" + sites.Sink + "\nDomains=" + strings.Join(routed, " ") + "\n"
	if b, err := os.ReadFile(dropInFile); err == nil && string(b) == content {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(dropInFile), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(dropInFile, []byte(content), 0o644); err != nil {
		return err
	}
	return restartResolved()
}

func (s *linuxSites) Unroute() error {
	if err := removeDropIn(); err != nil {
		return err
	}
	return s.setRedirect(false)
}

// Suspend: without the program redirected queries would get no answer at all.
func (s *linuxSites) Suspend() {
	if err := s.setRedirect(false); err != nil {
		s.p.log("protected sites: %v", err)
	}
}

func (s *linuxSites) Block(ips []netip.Addr, quic bool, exempt []netip.Addr) error {
	if len(ips) == 0 && !quic {
		return nftApply(nft.Delete(nft.SitesTable))
	}
	s.p.mu.Lock()
	marks := slices.Clone(s.p.found.Marks)
	s.p.mu.Unlock()
	return nftApply(nft.Sites{Addresses: ips, QUIC: quic, Exempt: exempt, FWMarks: marks}.Ruleset())
}

func (s *linuxSites) Reset(ips []netip.Addr) {
	if len(ips) == 0 {
		return
	}
	if _, err := output("ss", "-K", "-t", "-n", unixnet.ToFilter(ips)); err != nil {
		s.p.log("protected sites: ending connections: %v", err)
	}
}

func (s *linuxSites) Policies(on bool) ([]string, error) {
	record := filepath.Join(s.p.dirs.State, browsersFile)
	var added []string
	if b, err := os.ReadFile(record); err == nil {
		json.Unmarshal(b, &added)
	}
	save := func() {
		b, _ := json.Marshal(added)
		os.WriteFile(record, b, 0o600)
	}
	if on {
		return sites.EnforceLinux("", added, func(file string) {
			added = append(added, file)
			save() // recorded first, so that it can always be undone
		})
	}
	if len(added) == 0 {
		return nil, nil
	}
	left, err := sites.ReleaseLinux("", added)
	added = left
	save()
	return nil, err
}

func (s *linuxSites) Flush() {
	output("resolvectl", "flush-caches") // not there or not running: nothing to flush
	output("nscd", "-i", "hosts")
}

func (s *linuxSites) Visits() []netip.Addr {
	b, err := os.ReadFile("/proc/net/tcp")
	if err != nil {
		return nil
	}
	return slices.DeleteFunc(unixnet.Connected(string(b)), func(a netip.Addr) bool {
		_, ok := sites.Index(a)
		return !ok
	})
}
