// Package config reads and writes anyvpn.ini.
package config

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"anyvpn/internal/policy"
	"anyvpn/internal/sites"
)

// Adapter lock modes.
const (
	LockAuto   = "auto"   // lock only to a VPN tunnel adapter on this computer
	LockAlways = "always" // always lock to the adapter in use when approving
	LockOff    = "off"
)

// MaxGuard is how many programs can be protected.
const MaxGuard = 64

// DefaultUIPort is where the web interface of Linux and macOS listens.
const DefaultUIPort = 47800

// Config is the whole of anyvpn.ini.
type Config struct {
	Interval            time.Duration
	MaxUnverified       time.Duration
	MaxUnverifiedTunnel time.Duration // used instead while a VPN tunnel here is unchanged; 0 = never
	MaxSilence          time.Duration
	Tripwire            bool
	Beat                time.Duration // gap between heartbeats on one tripwire connection
	UDPCheck            bool
	LockAdapter         string
	AllowLAN            bool
	Popup               bool
	UpdateCheck         bool
	AutoResume          bool
	Follow              policy.Follow
	IPv4Prefix          int
	TrustRanges         []netip.Prefix
	BlockRanges         []netip.Prefix
	BlockCountry        []string
	AllowCountry        []string
	Guard               []string // programs that get Internet only while protected
	Sites               []string // domains that open only while protected
	BrowserDNS          bool     // keep browsers on Windows DNS while sites are listed

	// Linux and macOS. Windows allows the VPN by program (Allow) instead.
	VPNServers  []string // servers of the VPN, reachable also while blocked
	Autostart   bool     // protect from system start
	UIPort      int      // port of the local web interface
	Services4   []string
	Services6   []string
	Sentinels   []string
	STUNServers []string
	Allow       []string
}

// Default returns the settings used when anyvpn.ini says nothing.
func Default() Config {
	return Config{
		Interval:            2 * time.Second,
		MaxUnverified:       10 * time.Second,
		MaxUnverifiedTunnel: time.Minute,
		MaxSilence:          3 * time.Second,
		Tripwire:            true,
		Beat:                time.Second,
		UDPCheck:            true,
		LockAdapter:         LockAuto,
		Popup:               true,
		UpdateCheck:         true,
		AutoResume:          true,
		BrowserDNS:          true,
		UIPort:              DefaultUIPort,
		Follow:              policy.FollowIP,
		IPv4Prefix:          32,
		Services4: []string{
			"https://1.1.1.1/cdn-cgi/trace",            // needs no DNS; also reports the country
			"https://www.cloudflare.com/cdn-cgi/trace", // also reports the country
			"https://api.ipify.org",
			"https://ipv4.icanhazip.com",
			"https://checkip.amazonaws.com",
			"https://ifconfig.me/ip",
		},
		Services6: []string{
			"https://[2606:4700:4700::1111]/cdn-cgi/trace",
			"https://www.cloudflare.com/cdn-cgi/trace",
			"https://api6.ipify.org",
			"https://ipv6.icanhazip.com",
		},
		Sentinels: []string{
			"https://www.gstatic.com/generate_204",
			"https://cp.cloudflare.com/generate_204",
			"https://www.google.com/generate_204",
			"https://1.0.0.1/cdn-cgi/trace", // works without DNS
		},
		STUNServers: []string{
			"stun.cloudflare.com:3478",
			"stun.l.google.com:19302",
		},
	}
}

// Rules returns the address policy part of the configuration.
func (c Config) Rules() policy.Rules {
	return policy.Rules{
		Follow:         c.Follow,
		PrefixBits:     c.IPv4Prefix,
		TrustRanges:    slices.Clone(c.TrustRanges),
		BlockRanges:    slices.Clone(c.BlockRanges),
		BlockCountries: slices.Clone(c.BlockCountry),
		AllowCountries: slices.Clone(c.AllowCountry),
	}
}

// NormalizeCountry turns user input into an ISO 3166-1 alpha-2 code.
func NormalizeCountry(s string) (string, error) {
	s = strings.ToUpper(strings.TrimSpace(s))
	if len(s) != 2 || s[0] < 'A' || s[0] > 'Z' || s[1] < 'A' || s[1] > 'Z' {
		return "", fmt.Errorf("%q is not a two letter country code (for example DE, US, GB)", s)
	}
	if s == "UK" {
		s = "GB"
	}
	return s, nil
}

// ParseServer reads a VPN server: an address or a host name, with an optional
// port that is dropped (everything to that server is allowed).
func ParseServer(s string) (string, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	if a, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil {
		return a.Unmap().String(), nil
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Unmap().String(), nil
	}
	domain, err := sites.Normalize(s)
	if err != nil || !strings.Contains(s, ".") {
		return "", fmt.Errorf("%q is not a server address or name", s)
	}
	// Normalize drops "www." and "m.": keep the name as written
	if domain != s {
		domain = s
	}
	return domain, nil
}

// ParseRange accepts a CIDR range or a single address.
func ParseRange(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if a, err := netip.ParseAddr(s); err == nil {
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("%q is not an address or a range like 203.0.113.0/24", s)
	}
	if p.Addr().Is4In6() {
		return netip.Prefix{}, errors.New("write IPv4 ranges in IPv4 form")
	}
	if (p.Addr().Is4() && p.Bits() < 8) || (p.Addr().Is6() && p.Bits() < 16) {
		return netip.Prefix{}, fmt.Errorf("range %s is too wide", p)
	}
	return p.Masked(), nil
}

// Render writes the configuration back as an ini file.
func (c Config) Render() string {
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f+"\r\n", a...) }
	sec := func(d time.Duration) int { return int(d / time.Second) }
	w("# AnyVPN Kill Switch settings. After editing by hand: stop the program and start it again.")
	w("")
	w("# --- Which addresses are acceptable ---")
	w("# follow = ip       only the approved address (see ipv4_prefix)")
	w("# follow = country  any address in the same country as the approved one")
	w("# follow = network  same country AND same network operator (good for VPNs that rotate addresses)")
	w("follow = %s", c.Follow)
	w("# 32 = exact IPv4 address, 24 = anything in the same /24 block")
	w("ipv4_prefix = %d", c.IPv4Prefix)
	w("# Countries that never get Internet access, two letter codes. Repeat the line or separate by commas.")
	w("# Example: block_country = CN, RU")
	if len(c.BlockCountry) > 0 {
		w("block_country = %s", strings.Join(c.BlockCountry, ", "))
	}
	w("# Countries whose addresses are always accepted. A blocked country or range always wins.")
	w("# Example: allow_country = DE, NL")
	if len(c.AllowCountry) > 0 {
		w("allow_country = %s", strings.Join(c.AllowCountry, ", "))
	}
	w("# Ranges that are always accepted (trust_range) or never accepted (block_range)")
	for _, p := range c.TrustRanges {
		w("trust_range = %s", p)
	}
	for _, p := range c.BlockRanges {
		w("block_range = %s", p)
	}
	w("# Reconnect without asking when an accepted address comes back")
	w("auto_resume = %v", c.AutoResume)
	w("")
	w("# --- Detection ---")
	w("# Seconds between full address checks (1..30)")
	w("interval = %d", sec(c.Interval))
	w("# If the address cannot be confirmed for this long, pause the Internet (seconds)")
	w("max_unverified = %d", sec(c.MaxUnverified))
	w("# Used instead while the Internet goes only through the same VPN tunnel on this PC: traffic")
	w("# cannot leave past the VPN server then, and silence is an outage (seconds, 0 = never)")
	w("max_unverified_tunnel = %d", sec(c.MaxUnverifiedTunnel))
	w("# Tripwire: keeps connections open and reacts the instant one of them breaks")
	w("tripwire = %v", c.Tripwire)
	w("# Milliseconds between heartbeats on each tripwire connection (300..10000). Higher = less data")
	w("tripwire_beat = %d", c.Beat/time.Millisecond)
	w("# If no detector gets any answer for this long, pause the Internet (seconds, 0 = off)")
	w("max_silence = %d", sec(c.MaxSilence))
	w("# Fast UDP address check (STUN); also catches UDP leaving through another address")
	w("udp_check = %v", c.UDPCheck)
	w("")
	w("# --- Firewall ---")
	w("# lock_adapter = auto    if the Internet goes through a VPN tunnel on this PC (and you allowed")
	w("#                        its program), let traffic use ONLY that tunnel: a drop is blocked instantly")
	w("# lock_adapter = always  lock to whatever adapter is in use when you approve")
	w("# lock_adapter = off")
	w("lock_adapter = %s", c.LockAdapter)
	w("# Allow the local network while blocked (DNS stays closed)")
	w("allow_lan = %v", c.AllowLAN)
	w("# Show a warning window when the Internet is blocked")
	w("popup = %v", c.Popup)
	w("# Look for a new version on GitHub (only while protected)")
	w("update_check = %v", c.UpdateCheck)
	w("")
	w("# --- Services ---")
	for _, s := range c.Services4 {
		w("service4 = %s", s)
	}
	for _, s := range c.Services6 {
		w("service6 = %s", s)
	}
	for _, s := range c.Sentinels {
		w("sentinel = %s", s)
	}
	for _, s := range c.STUNServers {
		w("stun = %s", s)
	}
	w("")
	w("# Programs that keep Internet access even while blocked. This can leak: list VPN clients only.")
	for _, a := range c.Allow {
		w("allow = %s", a)
	}
	w("")
	w("# Programs that may use the Internet only while protection is on and shows Protected.")
	w("# The block stays in Windows when this program is off, until the line is removed here")
	w("# in the program (or with: AnyVPNKillSwitch unlock).")
	for _, g := range c.Guard {
		w("guard = %s", g)
	}
	w("")
	w("# Sites (with all their subdomains) that open only while protection is on and shows Protected.")
	w("# Example: site = example.com")
	for _, s := range c.Sites {
		w("site = %s", s)
	}
	w("# While sites are listed, browser policies turn off the browsers' own DNS, so that every")
	w("# subdomain is blocked (Chrome, Edge, Brave, Firefox; they may say they are managed).")
	w("browser_dns = %v", c.BrowserDNS)
	// written only where used, so that the Windows file stays as it is
	if len(c.VPNServers) > 0 || c.Autostart || (c.UIPort != 0 && c.UIPort != DefaultUIPort) {
		w("")
		w("# --- Linux and macOS ---")
		w("# Servers of the VPN, reachable also while blocked: address or name, one per line")
		for _, s := range c.VPNServers {
			w("vpn_server = %s", s)
		}
		w("# Protect from system start: closed until an accepted address is seen")
		w("autostart = %v", c.Autostart)
		w("ui_port = %d", c.UIPort)
	}
	return b.String()
}

// Parse reads "key = value" lines. Invalid values are reported, never silently applied.
func Parse(text string) (Config, []string) {
	c := Default()
	var warns []string
	var s4, s6, sentinels, stun []string
	warnf := func(f string, a ...any) { warns = append(warns, fmt.Sprintf(f, a...)) }
	sc := bufio.NewScanner(strings.NewReader(strings.TrimPrefix(text, "\ufeff")))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			warnf("ignored line: %s", line)
			continue
		}
		k, v = strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v)
		num := func(min, max int, set func(int)) {
			n, err := strconv.Atoi(v)
			if err != nil || n < min || n > max {
				warnf("%s must be %d..%d, using default", k, min, max)
				return
			}
			set(n)
		}
		boolean := func(p *bool) {
			x, err := strconv.ParseBool(strings.ToLower(v))
			if err != nil {
				warnf("%s must be true or false, using default", k)
				return
			}
			*p = x
		}
		countries := func(dst *[]string) {
			for _, f := range splitList(v) {
				cc, err := NormalizeCountry(f)
				if err != nil {
					warnf("%s IGNORED: %v", k, err)
					continue
				}
				if !slices.Contains(*dst, cc) {
					*dst = append(*dst, cc)
				}
			}
		}
		ranges := func(dst *[]netip.Prefix) {
			for _, f := range splitList(v) {
				p, err := ParseRange(f)
				if err != nil {
					warnf("%s IGNORED: %v", k, err)
					continue
				}
				if !slices.Contains(*dst, p) {
					*dst = append(*dst, p)
				}
			}
		}
		switch k {
		case "follow":
			switch f := policy.Follow(strings.ToLower(v)); f {
			case policy.FollowIP, policy.FollowCountry, policy.FollowNetwork:
				c.Follow = f
			default:
				warnf("follow must be ip, country or network, using ip")
			}
		case "interval":
			num(1, 30, func(n int) { c.Interval = time.Duration(n) * time.Second })
		case "max_unverified":
			num(3, 300, func(n int) { c.MaxUnverified = time.Duration(n) * time.Second })
		case "max_unverified_tunnel":
			num(0, 600, func(n int) { c.MaxUnverifiedTunnel = time.Duration(n) * time.Second })
		case "max_silence":
			num(0, 60, func(n int) {
				if n == 1 {
					n = 2
					warnf("max_silence raised to 2")
				}
				c.MaxSilence = time.Duration(n) * time.Second
			})
		case "tripwire":
			boolean(&c.Tripwire)
		case "tripwire_beat":
			num(300, 10000, func(n int) { c.Beat = time.Duration(n) * time.Millisecond })
		case "udp_check":
			boolean(&c.UDPCheck)
		case "lock_adapter":
			switch m := strings.ToLower(v); m {
			case LockAuto, LockAlways, LockOff:
				c.LockAdapter = m
			default:
				warnf("lock_adapter must be auto, always or off, using auto")
			}
		case "allow_lan":
			boolean(&c.AllowLAN)
		case "popup":
			boolean(&c.Popup)
		case "update_check":
			boolean(&c.UpdateCheck)
		case "auto_resume":
			boolean(&c.AutoResume)
		case "browser_dns":
			boolean(&c.BrowserDNS)
		case "vpn_server":
			host, err := ParseServer(v)
			if err != nil {
				warnf("vpn_server IGNORED: %v", err)
				break
			}
			if !slices.Contains(c.VPNServers, host) {
				c.VPNServers = append(c.VPNServers, host)
			}
		case "autostart":
			boolean(&c.Autostart)
		case "ui_port":
			num(1024, 65535, func(n int) { c.UIPort = n })
		case "ipv4_prefix":
			num(16, 32, func(n int) { c.IPv4Prefix = n })
		case "block_country":
			countries(&c.BlockCountry)
		case "allow_country":
			countries(&c.AllowCountry)
		case "trust_range":
			ranges(&c.TrustRanges)
		case "block_range":
			ranges(&c.BlockRanges)
		case "service4":
			s4 = append(s4, v)
		case "service6":
			s6 = append(s6, v)
		case "sentinel":
			sentinels = append(sentinels, v)
		case "stun":
			stun = append(stun, v)
		case "allow":
			c.Allow = append(c.Allow, strings.Trim(v, `"`))
		case "site":
			domains, err := sites.Parse(v)
			if err != nil {
				warnf("site IGNORED: %v", err)
				break
			}
			for _, domain := range domains {
				switch {
				case len(c.Sites) >= sites.Max:
					warnf("site IGNORED: at most %d sites", sites.Max)
				case !slices.Contains(c.Sites, domain):
					c.Sites = append(c.Sites, domain)
				}
			}
		case "guard":
			path := strings.Trim(v, `"`)
			switch {
			case path == "" || slices.ContainsFunc(c.Guard, func(g string) bool { return strings.EqualFold(g, path) }):
			case len(c.Guard) >= MaxGuard:
				warnf("guard IGNORED: at most %d programs", MaxGuard)
			default:
				c.Guard = append(c.Guard, path)
			}
		default:
			warnf("unknown key: %s", k)
		}
	}
	for _, p := range []struct{ got, dst *[]string }{{&s4, &c.Services4}, {&s6, &c.Services6}, {&sentinels, &c.Sentinels}, {&stun, &c.STUNServers}} {
		if len(*p.got) > 0 {
			*p.dst = *p.got
		}
	}
	c.AllowCountry = slices.DeleteFunc(c.AllowCountry, func(cc string) bool {
		blocked := slices.Contains(c.BlockCountry, cc)
		if blocked {
			warnf("%s is both blocked and allowed; it stays blocked", cc)
		}
		return blocked
	})
	if len(c.AllowCountry) == 0 {
		c.AllowCountry = nil
	}
	// a site already covered by a wider entry is not listed twice
	var list []string
	for _, domain := range c.Sites {
		list, _ = sites.Add(list, domain)
	}
	c.Sites = list
	// The freshness window must leave room for a few checks.
	if min := 3 * c.Interval; c.MaxUnverified < min {
		c.MaxUnverified = min
		warnf("max_unverified raised to 3 x interval")
	}
	return c, warns
}

func splitList(v string) []string {
	return strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ';' || unicode.IsSpace(r) })
}

// Load reads path, creating it with default settings if it does not exist.
func Load(path string) (Config, []string) {
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		c := Default()
		if err := Save(path, c); err != nil {
			return c, []string{"cannot create config: " + err.Error()}
		}
		return c, nil
	}
	if err != nil {
		return Default(), []string{"cannot read config: " + err.Error()}
	}
	return Parse(string(b))
}

// Save writes c to path.
func Save(path string, c Config) error {
	return os.WriteFile(path, []byte(c.Render()), 0o644)
}
