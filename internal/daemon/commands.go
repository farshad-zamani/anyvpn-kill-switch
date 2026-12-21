package daemon

// The commands of the command line and of the web window. They follow those of
// the Windows program (cmd/anyvpn).

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"anyvpn/internal/config"
	"anyvpn/internal/engine"
	"anyvpn/internal/policy"
	"anyvpn/internal/sites"
)

// Request is one command.
type Request struct {
	Cmd string `json:"cmd"`
	Arg string `json:"arg,omitempty"`
}

// Response is its answer. ID names the addresses "prepare" showed.
type Response struct {
	OK    bool   `json:"ok"`
	Text  string `json:"text,omitempty"`
	Hint  string `json:"hint,omitempty"`
	State int    `json:"state"`
	ID    int    `json:"id,omitempty"`
}

type pending struct {
	cand      policy.Candidate
	countries map[netip.Addr]string
	epoch     uint64
	at        time.Time
	id        int
}

// Handle runs a command.
func (d *Daemon) Handle(r Request) Response {
	// These must answer while a check or an approval is running.
	switch r.Cmd {
	case "ui":
		return Response{OK: true, Text: d.UI(), State: d.state()}
	case "update-check":
		text, err := d.checkUpdate()
		if err != nil {
			return Response{Text: err.Error(), State: d.state()}
		}
		return Response{OK: true, Text: text, State: d.state()}
	case "range-suggest":
		ranges, hint, err := suggestRange(r.Arg)
		if err != nil {
			return Response{Text: err.Error(), State: d.state()}
		}
		return Response{OK: true, Text: ranges, Hint: hint, State: d.state()}
	}
	d.opMu.Lock()
	defer d.opMu.Unlock()
	res := Response{OK: true}
	reply := func(text string, err error) {
		if err != nil {
			res.OK, res.Text = false, err.Error()
		} else {
			res.Text = text
		}
	}
	if d.closed.Load() {
		return Response{Text: "the program is closing; try again"}
	}
	s := d.cur.Load()
	if !s.on {
		switch r.Cmd {
		case "check", "prepare", "approve", "block", "test":
			return Response{Text: errOff.Error()}
		}
	}
	switch r.Cmd {
	case "ping":
		res.Text = "on"
		if !s.on {
			res.Text = "off"
		}
	case "status":
		res.Text = d.status()
	case "check":
		d.survey(s)
		res.Text = d.status()
	case "prepare":
		text, id, err := d.prepare(s)
		res.ID = id
		reply(text, err)
	case "approve":
		id, _ := strconv.Atoi(r.Arg)
		reply("Approved. Internet is open and the new address is locked.", d.approve(s, id))
	case "block":
		s.eng.ManualBlock()
		res.Text = "Internet blocked. Use 'approve' to reconnect."
	case "test":
		res.Text = d.selfTest(s)
	case "vpn-list", "vpn-add", "vpn-remove":
		reply(d.vpnCmd(r))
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
	case "notify":
		reply(d.notifyCmd())
	case "location":
		reply(d.locationCmd(), nil)
	case "history":
		reply(d.historyCmd(r.Arg))
	case "start":
		if s.on {
			res.Text = "Protection is already on."
			break
		}
		d.turnOn("turned on by the user", false, false)
		res.Text = "Turning protection on …"
	case "stop":
		if !s.on {
			res.Text = "Protection is already off."
			break
		}
		err := d.turnOff()
		if err == nil {
			d.pinServers(nil)
		}
		reply("Protection stopped. All rules of the kill switch are removed.", err)
	default:
		reply("", errors.New("unknown command"))
	}
	res.State = d.state()
	return res
}

func (d *Daemon) state() int {
	if s := d.cur.Load(); s != nil {
		return int(s.eng.State())
	}
	return 0
}

// prepare collects the addresses the user is going to approve.
func (d *Daemon) prepare(s *session) (string, int, error) {
	if s.eng.State() == engine.Armed {
		return "", 0, errors.New("already protected and open; nothing to approve")
	}
	cand, countries, epoch := d.survey(s)
	if !direct(cand) {
		return "", 0, errors.New("could not read any public address. Check the connection. If your VPN runs on this computer, add its server (anyvpn vpn add <address>), then try again")
	}
	if err := d.usable(s, cand); err != nil {
		return "", 0, fmt.Errorf("this connection cannot be approved: %w", err)
	}
	d.pend = pending{cand: cand, countries: countries, epoch: epoch, at: time.Now(), id: d.pend.id + 1}
	var b strings.Builder
	for _, c := range policy.Channels {
		for _, ip := range cand[c] {
			fmt.Fprintf(&b, "  %-6s %s  (%s)\n", c, ip, s.eng.Locate(ip))
		}
	}
	if len(cand[policy.IPv6]) == 0 {
		b.WriteString("  ipv6   none (will be blocked)\n")
	}
	if s.prober.Proxy() != nil && len(cand[policy.Proxy]) == 0 {
		b.WriteString("  proxy  unknown now; the first result after reconnecting will be locked\n")
	}
	return b.String(), d.pend.id, nil
}

// approve locks exactly the addresses shown to the user, after checking them again.
func (d *Daemon) approve(s *session, id int) error {
	if id != d.pend.id || d.pend.cand == nil || time.Since(d.pend.at) > 2*time.Minute {
		return errors.New("that list expired; run approve again")
	}
	p := d.pend
	d.pend.cand = nil
	again, countries, epoch := d.survey(s)
	if err := d.usable(s, again); err != nil {
		return err
	}
	if epoch != p.epoch || !direct(again) || !s.eng.Covers(p.cand, again) {
		return errors.New("the address or the network changed again; run approve once more and check the new value.\nIf your VPN keeps rotating addresses, try 'follow network' first")
	}
	for ip, cc := range p.countries {
		countries[ip] = cc
	}
	return s.eng.Lock(p.cand, countries, epoch, s.prober.Proxy() != nil, false)
}

// change edits the configuration, applies it and saves it. The caller holds opMu.
func (d *Daemon) change(edit func(c *config.Config)) error {
	next := d.cfg
	next.VPNServers = slices.Clone(next.VPNServers)
	next.BlockCountry = slices.Clone(next.BlockCountry)
	next.AllowCountry = slices.Clone(next.AllowCountry)
	next.Sites = slices.Clone(next.Sites)
	next.BlockRanges = slices.Clone(next.BlockRanges)
	next.TrustRanges = slices.Clone(next.TrustRanges)
	edit(&next)
	d.cfg = next
	d.publish()
	d.cur.Load().eng.SetOptions(options(&d.cfg))
	if err := config.Save(filepath.Join(d.dirs.Config, iniFile), d.cfg); err != nil {
		return fmt.Errorf("applied, but not saved: %w", err)
	}
	return nil
}

func list(p []netip.Prefix) string {
	var s []string
	for _, x := range p {
		s = append(s, x.String())
	}
	return names(s)
}

func names(s []string) string {
	if len(s) == 0 {
		return "none"
	}
	return strings.Join(s, ", ")
}

func (d *Daemon) policyText() string {
	var b strings.Builder
	fmt.Fprintf(&b, "Follow   : %s   (auto resume %v)\n", d.cfg.Follow, d.cfg.AutoResume)
	fmt.Fprintf(&b, "Blocked  : countries: %s | ranges: %s\n", names(d.cfg.BlockCountry), list(d.cfg.BlockRanges))
	fmt.Fprintf(&b, "Trusted  : countries: %s | ranges: %s\n", names(d.cfg.AllowCountry), list(d.cfg.TrustRanges))
	return b.String()
}

func (d *Daemon) status() string {
	var b strings.Builder
	s := d.cur.Load()
	if !s.on {
		b.WriteString("State    : OFF\n")
		b.WriteString("Next     : 'anyvpn on' turns protection on\n")
	} else {
		b.WriteString(strings.Replace(s.eng.Report(), "type 'approve'", "run 'anyvpn approve'", 1))
	}
	b.WriteString(d.policyText())
	if s.on {
		checks := s.interval
		udp := "off"
		if len(s.stun) > 0 {
			s.udp.mu.Lock()
			udp = "no answer yet"
			if time.Since(s.udp.ok) < 5*time.Second {
				udp = fmt.Sprintf("ok %d ms", s.udp.rtt.Milliseconds())
				if 5*s.interval <= s.maxAge {
					checks *= 2
				}
			} else if s.udp.err != "" {
				udp = "not answering"
			}
			s.udp.mu.Unlock()
		}
		trip := "off"
		if s.tripOn {
			var parts []string
			for _, t := range s.trip.Status() {
				if t.Up {
					parts = append(parts, fmt.Sprintf("%s %d ms", t.Host, t.RTT.Milliseconds()))
				} else {
					parts = append(parts, t.Host+" down")
				}
			}
			if trip = strings.Join(parts, ", "); trip == "" {
				trip = "connecting"
			}
		}
		fmt.Fprintf(&b, "Tripwire : %s\n", trip)
		fmt.Fprintf(&b, "UDP check: %s\n", udp)
		fmt.Fprintf(&b, "Checks   : full address check every %s\n", checks)
		fmt.Fprintf(&b, "Adapter  : lock %s\n", d.p.LockStatus())
		var servers []string
		for _, a := range d.p.Servers() {
			servers = append(servers, a.String())
		}
		fmt.Fprintf(&b, "VPN      : servers reachable while blocked: %s\n", names(servers))
	}
	fmt.Fprintf(&b, "Sites    : %d protected site(s) %s\n", len(d.cfg.Sites), d.sitesState())
	if p := d.sites.lastProblem(); p != "" {
		fmt.Fprintf(&b, "WARNING  : protected sites: %s\n", p)
	}
	if d.cfg.Autostart {
		b.WriteString("Startup  : protected from system start\n")
	}
	if server, pac := d.p.Proxy(); server != "" || pac != "" {
		fmt.Fprintf(&b, "Sysproxy : %s %s\n", server, pac)
	}
	if d.db != nil {
		fmt.Fprintf(&b, "Geo data : %s, IP to location by DB-IP (db-ip.com)\n", d.db.Date())
	}
	if s.on && !d.p.CanVerifyClosed() {
		b.WriteString("WARNING  : " + trappedText + "\n")
	}
	for _, w := range d.warns {
		fmt.Fprintf(&b, "WARNING  : %s\n", w)
	}
	return b.String()
}

const trappedText = "your VPN on this computer cannot reconnect while the Internet is blocked. Add its server: anyvpn vpn add <address>"

func (d *Daemon) followCmd(arg string) (string, error) {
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

func (d *Daemon) countryCmd(arg string) (string, error) {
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

func (d *Daemon) rangeCmd(arg string) (string, error) {
	usage := errors.New("use: range trust|block <cidr> | range trust|block current [bits] | range remove <cidr> | range list")
	f := strings.Fields(strings.ToLower(arg))
	if len(f) == 0 || f[0] == "list" {
		return d.policyText(), nil
	}
	if len(f) < 2 || (f[0] != "trust" && f[0] != "block" && f[0] != "remove") {
		return "", usage
	}
	eng := d.cur.Load().eng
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
		for _, ip := range eng.CurrentAddresses()[policy.IPv4] {
			if reason, bad := eng.Forbidden(ip); bad && f[0] == "trust" {
				return "", errors.New("refused: " + reason)
			}
			p, _ := ip.Prefix(bits)
			ranges = append(ranges, p)
		}
		if len(ranges) == 0 {
			return "", errors.New("no current IPv4 address; run 'check' first")
		}
	} else {
		for _, text := range f[1:] {
			p, err := config.ParseRange(strings.Trim(text, ","))
			if err != nil {
				return "", err
			}
			ranges = append(ranges, p)
		}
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

// suggestRange builds ranges around the addresses picked in the window:
// "size key key…" with size as policy.RangeSize.
func suggestRange(arg string) (ranges, hint string, err error) {
	f := strings.Fields(arg)
	if len(f) < 2 {
		return "", "", nil
	}
	size, _ := strconv.Atoi(f[0])
	var selected []netip.Prefix
	for _, key := range f[1:] {
		p, err := config.ParseRange(key)
		if err != nil {
			return "", "", err
		}
		selected = append(selected, p)
	}
	out, err := policy.BuildRanges(selected, policy.RangeSize(max(size, 0)))
	if err != nil {
		return "", "", err
	}
	var s []string
	for _, p := range out {
		s = append(s, p.String())
	}
	return strings.Join(s, ", "), "Covers " + policy.SizeText(out) + ".", nil
}

func (d *Daemon) lookupCmd(arg string) (string, error) {
	ip, err := netip.ParseAddr(strings.TrimSpace(arg))
	if err != nil {
		return "", errors.New("use: lookup <ip address>")
	}
	eng := d.cur.Load().eng
	text := fmt.Sprintf("%s: %s", ip, eng.Locate(ip))
	if reason, bad := eng.Forbidden(ip); bad {
		text += "\nBLOCKED by your settings: " + reason
	}
	return text, nil
}

// notifyCmd sends a message, so that the user can see whether the system shows it.
func (d *Daemon) notifyCmd() (string, error) {
	const title, text = "AnyVPN Kill Switch", "This is a test message."
	if t, ok := d.p.(NotifyTester); ok {
		return t.NotifyTest(title, text)
	}
	d.p.Notify(title, text, false)
	return "A test message was sent.", nil
}

func (d *Daemon) locationCmd() string {
	l, ok := d.p.(LocationReporter)
	if !ok {
		return "This system cannot tell whether its location services are on."
	}
	switch l.Location() {
	case "on":
		return "Location services are on: this computer can be located from the Wi-Fi networks around it, also through a VPN."
	case "off":
		return "Location services are off."
	}
	return "It cannot be told whether location services are on."
}

func (d *Daemon) adapterCmd(arg string) (string, error) {
	m := strings.ToLower(strings.TrimSpace(arg))
	switch m {
	case "":
		return "Adapter lock " + d.p.LockStatus(), nil
	case config.LockAuto, config.LockAlways, config.LockOff:
	default:
		return "", errors.New("use: adapter auto | always | off")
	}
	d.p.SetLockMode(m)
	if err := d.change(func(c *config.Config) { c.LockAdapter = m }); err != nil {
		return "", err
	}
	d.cur.Load().eng.Rearm()
	return "Adapter lock " + d.p.LockStatus(), nil
}

func (d *Daemon) vpnCmd(r Request) (string, error) {
	servers := slices.Clone(d.cfg.VPNServers)
	arg := strings.TrimSpace(r.Arg)
	switch r.Cmd {
	case "vpn-add":
		for _, f := range strings.Fields(strings.ReplaceAll(arg, ",", " ")) {
			s, err := config.ParseServer(f)
			if err != nil {
				return "", err
			}
			if !slices.Contains(servers, s) {
				servers = append(servers, s)
			}
		}
		if len(servers) == len(d.cfg.VPNServers) && arg == "" {
			return "", errors.New("give the address or name of your VPN server")
		}
	case "vpn-remove":
		if n, err := strconv.Atoi(arg); err == nil && n >= 1 && n <= len(servers) {
			servers = slices.Delete(servers, n-1, n)
		} else if s, err := config.ParseServer(arg); err == nil && slices.Contains(servers, s) {
			servers = slices.DeleteFunc(servers, func(x string) bool { return x == s })
		} else {
			return "", errors.New("give the server or its number shown by 'vpn list'")
		}
	}
	if r.Cmd != "vpn-list" {
		if err := d.change(func(c *config.Config) { c.VPNServers = servers }); err != nil {
			return "", err
		}
		if s := d.cur.Load(); s.on {
			ctx, cancel := context.WithTimeout(s.ctx, 5*time.Second)
			d.resolveServers(ctx, s)
			cancel()
			d.applyServers(s)
			s.eng.Rearm()
		}
	}
	var b strings.Builder
	if len(servers) == 0 {
		b.WriteString("No VPN servers given.\n")
	} else {
		b.WriteString("Reachable even while blocked:\n")
		for i, s := range servers {
			note := ""
			if _, err := netip.ParseAddr(s); err != nil {
				var ips []string
				for _, a := range d.servers.addresses([]string{s}) {
					ips = append(ips, a.String())
				}
				if len(ips) > 0 {
					note = "   (" + strings.Join(ips, ", ") + ")"
				}
			}
			fmt.Fprintf(&b, "  %d. %s%s\n", i+1, s, note)
		}
	}
	if s := d.cur.Load(); s.on {
		var all []string
		for _, a := range d.p.Servers() {
			all = append(all, a.String())
		}
		fmt.Fprintf(&b, "Allowed now (given and found): %s\n", names(all))
	}
	return b.String(), nil
}

func (d *Daemon) siteCmd(r Request) (string, error) {
	current := slices.Clone(d.cfg.Sites)
	arg := strings.TrimSpace(r.Arg)
	var notes []string
	switch r.Cmd {
	case "site-add":
		domains, err := sites.Parse(arg)
		if err != nil {
			return "", err
		}
		for _, domain := range domains {
			next, covered := sites.Add(current, domain)
			if covered != "" {
				if covered != domain {
					notes = append(notes, domain+" is already covered by "+covered+".")
				}
				continue
			}
			if len(next) > sites.Max {
				return "", fmt.Errorf("at most %d sites can be protected", sites.Max)
			}
			current = next
		}
	case "site-remove":
		if n, err := strconv.Atoi(arg); err == nil && n >= 1 && n <= len(current) {
			current = slices.Delete(current, n-1, n)
		} else if domain, err := sites.Normalize(arg); err == nil && slices.Contains(current, domain) {
			current = slices.DeleteFunc(current, func(s string) bool { return s == domain })
		} else {
			return "", errors.New("give the domain or its number shown by 'site list'")
		}
	}
	if r.Cmd != "site-list" {
		if err := d.change(func(c *config.Config) { c.Sites = current }); err != nil {
			return "", err
		}
		d.logf("protected sites: %d", len(current))
	}
	if len(current) == 0 {
		return "No protected sites.", nil
	}
	var b strings.Builder
	for _, n := range notes {
		b.WriteString(n + "\n")
	}
	b.WriteString("Open only while protected (with their subdomains):\n")
	for i, s := range current {
		fmt.Fprintf(&b, "  %d. %s\n", i+1, s)
	}
	return b.String(), nil
}

func (d *Daemon) autostartCmd(arg string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(arg)) {
	case "":
	case "on", "off":
		on := strings.EqualFold(strings.TrimSpace(arg), "on")
		if err := d.change(func(c *config.Config) { c.Autostart = on }); err != nil {
			return "", err
		}
		d.logf("protect from system start: %v", on)
	default:
		return "", errors.New("use: autostart on | off")
	}
	if d.cfg.Autostart {
		return "Protect from system start: on. The Internet stays closed after a restart until an accepted address is seen.", nil
	}
	return "Protect from system start: off.", nil
}

// historyCmd keeps, bans or forgets an address or range of the list.
func (d *Daemon) historyCmd(arg string) (string, error) {
	verb, key, _ := strings.Cut(strings.TrimSpace(arg), " ")
	p, err := config.ParseRange(key)
	if err != nil {
		return "", err
	}
	single := p.IsSingleIP()
	addr := p.Addr()
	// IPv6 temporary addresses rotate inside their /64
	if single && addr.Is6() {
		p, _ = addr.Prefix(64)
	}
	same := func(x netip.Prefix) bool { return x == p || (single && x == netip.PrefixFrom(addr, addr.BitLen())) }
	drop := func(c *config.Config) {
		c.TrustRanges = slices.DeleteFunc(c.TrustRanges, same)
		c.BlockRanges = slices.DeleteFunc(c.BlockRanges, same)
	}
	eng := d.cur.Load().eng
	switch verb {
	case "allow":
		if single {
			if reason, bad := eng.Forbidden(addr); bad && !slices.ContainsFunc(d.cfg.BlockRanges, same) {
				return "", errors.New("refused: " + reason + ". Remove that rule first")
			}
		}
		err = d.change(func(c *config.Config) {
			drop(c)
			c.TrustRanges = append(c.TrustRanges, p)
		})
	case "block":
		err = d.change(func(c *config.Config) {
			drop(c)
			c.BlockRanges = append(c.BlockRanges, p)
		})
	case "remove":
		err = d.change(drop)
		if single && err == nil {
			if d.hist != nil {
				d.hist.Remove(addr)
			}
			eng.Revoke(addr)
			if !d.cur.Load().on {
				d.forgetRemembered(d.cfg.Rules(), addr)
			}
		}
	default:
		return "", errors.New("use: history allow|block|remove <address or range>")
	}
	if err != nil {
		return "", err
	}
	return d.policyText(), nil
}

// testAddress is what the self test asks for. A service addressed by IP is the
// honest test: DNS is closed while blocked, so a name would fail even if the
// traffic itself could get out. It must not be on this computer, which is always
// reachable.
func testAddress(services []string) string {
	for _, x := range services {
		u, err := url.Parse(x)
		if err != nil {
			continue
		}
		if a, err := netip.ParseAddr(u.Hostname()); err == nil && !a.IsLoopback() {
			return x
		}
	}
	return "http://1.1.1.1/"
}

// selfTest checks that another program really is cut off while blocked.
func (d *Daemon) selfTest(s *session) string {
	svc := testAddress(d.cfg.Services4)
	run := func() error {
		cmd, err := d.p.TestCommand(svc)
		if err != nil {
			return err
		}
		return cmd.Run()
	}
	if s.eng.State() != engine.Armed {
		return "The test needs the PROTECTED state."
	}
	if err := run(); err != nil {
		return fmt.Sprintf("INCONCLUSIVE: another program (curl) cannot reach %s even while open (%v).", svc, err)
	}
	if !s.eng.Hold("self test", 15*time.Second) {
		return "The state changed; try again."
	}
	err := run()
	s.eng.Release()
	if err == nil {
		return "FAILED: another program reached the Internet while blocked. Do not rely on this tool on this system."
	}
	return "PASSED: another program could reach the Internet while open and could not while blocked.\nThe connection reopens in a few seconds."
}
