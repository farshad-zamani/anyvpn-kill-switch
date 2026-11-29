package daemon

// Protected sites: domains that open only while protection is on and the address
// is accepted. While they are blocked
//   - their names point to this computer in the hosts file,
//   - the lookups of their subdomains are answered by the program,
//   - their addresses are blocked, which ends the connections a browser already
//     has and stops what it still remembers.
// All of it stays when the program ends, as far as it can without the program.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"anyvpn/internal/engine"
	"anyvpn/internal/sites"
)

const verifyEvery = 5 * time.Second

// webAddresses notice visits to blocked sites; tests use other ports.
var webAddresses = [2]string{sites.Sink + ":443", sites.Sink + ":80"}

// siteState records what was changed, so that any later run can undo it.
type siteState struct {
	Hosts   bool       `json:"hosts,omitempty"` // our lines are in the hosts file
	IPs     sites.Seen `json:"ips,omitempty"`   // addresses the sites were seen at
	CutFrom int64      `json:"cutFrom,omitempty"`
	CutFor  string     `json:"cutFor,omitempty"`
	CutDone bool       `json:"cutDone,omitempty"`
}

type siteWatch struct {
	mu        sync.Mutex // the blocking below
	applied   string
	checked   time.Time
	resolving bool
	cutKey    string

	hostsMu sync.Mutex
	problem atomic.Pointer[string]

	listening map[string]bool // responder addresses that work; under mu
	listenAt  time.Time       // last attempt
	prepared  bool
	web       bool // something can listen for visits
	webTried  bool
	closers   []func()

	toldMu sync.Mutex
	told   map[string]time.Time
}

func (w *siteWatch) lastProblem() string {
	if p := w.problem.Load(); p != nil {
		return *p
	}
	return ""
}

func (d *Daemon) siteStatePath() string { return filepath.Join(d.dirs.State, siteFile) }

func (d *Daemon) loadSites() siteState {
	var s siteState
	if b, err := os.ReadFile(d.siteStatePath()); err == nil {
		json.Unmarshal(b, &s)
	}
	return s
}

func (d *Daemon) saveSites(s siteState) {
	b, err := json.Marshal(s)
	if err == nil {
		err = writeFile(d.siteStatePath(), b, 0o600)
	}
	if err != nil {
		d.logf("protected sites: %v", err)
	}
}

// editHosts rewrites the hosts file if edit changes it. It is written in place:
// the file may be a link or mounted from elsewhere.
func (d *Daemon) editHosts(edit func(string) string) error {
	d.sites.hostsMu.Lock()
	defer d.sites.hostsMu.Unlock()
	path := d.p.Sites().HostsFile()
	old, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	next := edit(string(old))
	if next == string(old) {
		return nil
	}
	return os.WriteFile(path, []byte(next), 0o644)
}

// sitesAllowed reports whether protected sites may be open now.
func (d *Daemon) sitesAllowed() bool {
	s := d.cur.Load()
	return s != nil && s.on && s.eng.State() == engine.Armed
}

func (d *Daemon) sitesState() string {
	if d.sitesAllowed() {
		return "open"
	}
	return "blocked"
}

// protected is the address a name of a protected site resolves to.
func (d *Daemon) protected(name string) (netip.Addr, bool) {
	domains := d.snap.Load().Sites
	domain, ok := sites.Match(name, domains)
	if !ok {
		return netip.Addr{}, false
	}
	d.sites.mu.Lock()
	web := d.sites.web
	d.sites.mu.Unlock()
	if web {
		return netip.MustParseAddr(sites.Sink), true
	}
	return sites.Address(slices.Index(domains, domain)), true
}

// listen starts the responder for protected names and the listener that notices
// visits.
func (d *Daemon) listen() {
	sys := d.p.Sites()
	d.sites.mu.Lock()
	defer d.sites.mu.Unlock()
	if d.sites.listening == nil {
		d.sites.listening = map[string]bool{}
	}
	// what failed is tried again now and then, not on every look
	if time.Since(d.sites.listenAt) < 30*time.Second {
		return
	}
	d.sites.listenAt = time.Now()
	if !d.sites.prepared {
		if err := sys.Prepare(); err != nil {
			d.logf("protected sites: %v", err)
		} else {
			d.sites.prepared = true
		}
	}
	r := &sites.Resolver{Protected: d.protected, Forward: sys.Forward, Dialer: net.Dialer{Control: d.p.Control}}
	for _, addr := range sys.Listen() {
		if d.sites.listening[addr] {
			continue
		}
		udp, err := net.ListenPacket("udp", addr)
		if err != nil {
			d.logf("protected sites: subdomains cannot be answered at %s: %v", addr, err)
			continue
		}
		tcp, err := net.Listen("tcp", addr)
		if err != nil {
			udp.Close()
			d.logf("protected sites: subdomains cannot be answered at %s: %v", addr, err)
			continue
		}
		d.sites.listening[addr] = true
		d.sites.closers = append(d.sites.closers, func() { udp.Close(); tcp.Close() })
		go r.ServeUDP(udp)
		go r.ServeTCP(tcp)
	}
	if d.sites.webTried {
		return
	}
	d.sites.webTried = true
	secure, err := net.Listen("tcp4", webAddresses[0])
	if err != nil {
		d.logf("another program holds the web ports; visits to protected sites are read from the connection table (%v)", err)
		d.wg.Add(1)
		go d.watchVisits()
		return
	}
	server := &sites.Server{OnVisit: d.tellSite, Page: blockedPage}
	d.sites.web = true
	d.sites.closers = append(d.sites.closers, func() { secure.Close() })
	go server.Serve(secure)
	if plain, err := net.Listen("tcp4", webAddresses[1]); err == nil {
		d.sites.closers = append(d.sites.closers, func() { plain.Close() })
		go server.Serve(plain)
	}
}

// watchVisits notices visits while another program owns the web ports.
func (d *Daemon) watchVisits() {
	defer d.wg.Done()
	seen := map[netip.Addr]time.Time{}
	for {
		select {
		case <-d.ctx.Done():
			return
		case <-time.After(time.Second):
		}
		domains := d.snap.Load().Sites
		now := time.Now()
		for _, a := range d.p.Sites().Visits() {
			at, ok := sites.Index(a)
			if ok && at < len(domains) && now.Sub(seen[a]) > time.Minute {
				seen[a] = now
				d.tellSite(domains[at])
			}
		}
	}
}

func blockedPage(host string) string {
	return "<!doctype html><meta charset=utf-8><title>Blocked by AnyVPN Kill Switch</title>" +
		"<body style=\"font:16px system-ui,sans-serif;max-width:34em;margin:15vh auto;padding:0 1em\">" +
		"<h1 style=\"color:#b91c1c\">This site is protected</h1><p><b>" + htmlText(host) + "</b> opens only while " +
		"AnyVPN Kill Switch is fully on and shows <b>Protected</b>.</p><p>Turn protection on, then reload the page.</p>"
}

func htmlText(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;").Replace(s)
}

// tellSite explains why a protected site does not open.
func (d *Daemon) tellSite(host string) {
	domain, ok := sites.Match(host, d.snap.Load().Sites)
	if !ok || d.sitesAllowed() {
		return
	}
	d.sites.toldMu.Lock()
	// programs ask for popular sites all the time: do not repeat soon
	recent := time.Since(d.sites.told[domain]) < 5*time.Minute
	if d.sites.told == nil {
		d.sites.told = map[string]time.Time{}
	}
	if !recent {
		d.sites.told[domain] = time.Now()
	}
	d.sites.toldMu.Unlock()
	if recent {
		return
	}
	d.logf("protected site %s was asked for without protection: blocked", domain)
	d.p.Notify("Site blocked: "+domain, domain+" opens only while AnyVPN Kill Switch is on and shows Protected.", true)
}

// siteLoop keeps the protected sites blocked or open as the state demands.
func (d *Daemon) siteLoop() {
	defer d.wg.Done()
	var collected time.Time
	var collectedFor string
	var pausedSince time.Time
	for {
		select {
		case <-d.ctx.Done():
			return
		case <-time.After(300 * time.Millisecond):
		}
		domains := d.snap.Load().Sites
		block := len(domains) > 0
		if s := d.cur.Load(); block && s.on {
			st := s.eng.State()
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
		d.applySites(block, domains)
		// while open, note where the sites are now
		if key := strings.Join(domains, ","); !block && len(domains) > 0 && (key != collectedFor || time.Since(collected) > 30*time.Second) {
			collected, collectedFor = time.Now(), key
			d.wg.Add(1)
			go func() {
				defer d.wg.Done()
				d.collectSites(domains)
			}()
		}
	}
}

// applySites blocks the domains or opens them.
func (d *Daemon) applySites(block bool, domains []string) {
	browsers := d.snap.Load().BrowserDNS && len(domains) > 0
	w := &d.sites
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(domains) == 0 {
		block = false
	}
	key := fmt.Sprint(block, domains, browsers, w.web)
	if key == w.applied && time.Since(w.checked) < verifyEvery {
		return
	}
	changed := key != w.applied
	if len(domains) == 0 {
		if s := d.loadSites(); len(s.IPs) > 0 {
			s.IPs = nil
			d.saveSites(s)
		}
	}
	var err error
	conflicts, policy := d.p.Sites().Policies(browsers)
	if policy == nil && len(conflicts) > 0 {
		policy = fmt.Errorf("%s has its own policy: turn off its secure DNS, or subdomains may open", strings.Join(conflicts, ", "))
	}
	if block {
		err = d.blockSites(domains)
	} else {
		err = d.openSites()
	}
	if err == nil {
		err = policy
	}
	w.applied, w.checked = key, time.Now()
	text := ""
	if err != nil {
		text = err.Error()
	}
	if text != w.lastProblem() && text != "" {
		d.logf("protected sites: %s", text)
	}
	w.problem.Store(&text)
	if changed && len(domains) > 0 {
		d.logf("protected sites: %s", map[bool]string{true: "blocked", false: "open"}[block])
	}
}

// blockSites does the blocking. The caller holds sites.mu.
func (d *Daemon) blockSites(domains []string) error {
	sys := d.p.Sites()
	s := d.loadSites()
	if s.IPs == nil {
		s.IPs = sites.Seen{}
	}
	fresh := s.CutFrom == 0 || s.CutFor != strings.Join(domains, ",")
	if fresh {
		s.CutFrom, s.CutFor, s.CutDone = time.Now().Unix(), strings.Join(domains, ","), false
	}
	s.Hosts = true
	d.saveSites(s) // recorded first, so that it can always be undone

	// the addresses first: this holds even if the names cannot be blocked
	cut := d.cut(s)
	if cut == nil && fresh {
		sys.Reset(s.IPs.Addresses())
	}
	if !s.CutDone && !d.sites.resolving && d.ctx.Err() == nil {
		d.sites.resolving = true
		d.wg.Add(1)
		go func() {
			defer d.wg.Done()
			d.resolveSites(slices.Clone(domains))
		}()
	}
	web := d.sites.web
	if err := d.editHosts(func(old string) string {
		return sites.UnixHosts.With(old, domains, func(i int) string {
			if web {
				return sites.Sink
			}
			return sites.Address(i).String()
		})
	}); err != nil {
		return fmt.Errorf("the hosts file cannot be written: %w", err)
	}
	if err := sys.Route(domains); err != nil {
		return fmt.Errorf("subdomains may open, the listed names are blocked: %w", err)
	}
	if fresh {
		sys.Flush()
	}
	if cut != nil {
		return fmt.Errorf("the addresses of the sites could not be blocked: %w", cut)
	}
	return nil
}

// openSites lifts every block. The caller holds sites.mu.
func (d *Daemon) openSites() error {
	sys := d.p.Sites()
	s := d.loadSites()
	if d.sites.cutKey != "" || s.CutFrom != 0 {
		if err := sys.Block(nil, false, nil); err != nil {
			return err
		}
		d.sites.cutKey = ""
		s.CutFrom, s.CutFor = 0, ""
		d.saveSites(s)
	}
	if !s.Hosts {
		return nil
	}
	if err := sys.Unroute(); err != nil {
		return err
	}
	if err := d.editHosts(sites.WithoutBlock); err != nil {
		return fmt.Errorf("the hosts file cannot be written: %w", err)
	}
	s.Hosts = false
	d.saveSites(s)
	sys.Flush()
	return nil
}

// cut blocks the addresses of the sites. The caller holds sites.mu.
func (d *Daemon) cut(s siteState) error {
	since := time.Since(time.Unix(s.CutFrom, 0))
	asn := func(a netip.Addr) uint32 {
		if d.db == nil {
			return 0
		}
		return d.db.Locate(a).ASN
	}
	list := s.IPs.Cut(since, true, asn)
	// without its DNS server nothing at all would work
	keep := d.p.Resolvers()
	list = slices.DeleteFunc(list, func(a netip.Addr) bool { return slices.Contains(keep, a) })
	quic := since < sites.QuicPause
	exempt := append(d.p.Servers(), d.servers.addresses(d.snap.Load().VPNServers)...)
	slices.SortFunc(exempt, netip.Addr.Compare)
	exempt = slices.Compact(exempt)
	key := fmt.Sprint(list, quic, exempt)
	// checked again every time: other programs may flush the rules
	if err := d.p.Sites().Block(list, quic, exempt); err != nil {
		return err
	}
	d.sites.cutKey = key
	return nil
}

// addresses asks for the addresses of names, a few at a time.
func (d *Daemon) addresses(names []string) []netip.Addr {
	s := d.cur.Load()
	if s == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(d.ctx, 4*time.Second)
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
			ips := s.prober.Addresses(ctx, name)
			mu.Lock()
			out = append(out, ips...)
			mu.Unlock()
		}()
	}
	wg.Wait()
	return out
}

// collectSites remembers where the sites are while they are open, so that the
// same addresses can be blocked the moment protection ends.
func (d *Daemon) collectSites(domains []string) {
	var names []string
	for _, domain := range domains {
		names = append(names, domain, "www."+domain)
	}
	ips := d.addresses(names)
	d.sites.mu.Lock()
	defer d.sites.mu.Unlock()
	if len(ips) == 0 {
		return
	}
	s := d.loadSites()
	if s.IPs == nil {
		s.IPs = sites.Seen{}
	}
	s.IPs.Add(ips, time.Now())
	s.IPs.Trim(time.Now())
	d.saveSites(s)
}

// resolveSites asks for the addresses of sites just blocked and adds them.
func (d *Daemon) resolveSites(domains []string) {
	var names []string
	for _, domain := range domains {
		names = append(names, sites.AddressNames(domain)...)
	}
	ips := d.addresses(names)

	d.sites.mu.Lock()
	defer d.sites.mu.Unlock()
	d.sites.resolving = false
	s := d.loadSites()
	if s.CutFrom == 0 || s.CutFor != strings.Join(domains, ",") || d.ctx.Err() != nil {
		return // opened again, or other sites by now
	}
	if s.IPs == nil {
		s.IPs = sites.Seen{}
	}
	s.IPs.Add(ips, time.Now())
	s.IPs.Trim(time.Now())
	s.CutDone = true
	d.saveSites(s)
	if err := d.cut(s); err != nil {
		d.logf("protected sites: %v", err)
		return
	}
	d.p.Sites().Reset(s.IPs.Addresses())
	d.logf("protected sites: %d address(es) of them are blocked too", len(s.IPs))
}

// suspendSites leaves the sites blocked as the program ends.
func (d *Daemon) suspendSites() {
	if domains := d.snap.Load().Sites; len(domains) > 0 {
		d.sites.mu.Lock()
		d.sites.applied = ""
		d.sites.mu.Unlock()
		d.applySites(true, domains)
		d.p.Sites().Suspend()
	}
	d.sites.mu.Lock()
	defer d.sites.mu.Unlock()
	for _, c := range d.sites.closers {
		c()
	}
	d.sites.closers = nil
}

// Cleanup removes everything the program changed in the system: the rules of
// the kill switch and the blocks of protected sites. It works without a running
// program and is used when it is removed.
func Cleanup(p Platform, dirs Dirs) error {
	sys := p.Sites()
	d := &Daemon{p: p, dirs: dirs}
	var errs []error
	errs = append(errs, p.Remove())
	errs = append(errs, sys.Block(nil, false, nil), sys.Unroute())
	_, err := sys.Policies(false)
	errs = append(errs, err)
	errs = append(errs, d.editHosts(func(old string) string {
		return sites.UnixHosts.WithPins(sites.WithoutBlock(old), nil)
	}))
	sys.Flush()
	os.Remove(d.siteStatePath())
	os.Remove(filepath.Join(dirs.Run, markOn))
	os.Remove(filepath.Join(dirs.Run, markOff))
	return errors.Join(errs...)
}
