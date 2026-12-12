// Package nft writes the nftables rules of the kill switch on Linux. It only
// builds the text given to "nft -f -", which applies it in one transaction.
//
// The kill switch is a table of its own that drops everything leaving this
// computer. What is open is a set with a timeout: the program has to refresh it
// every few seconds, so that the Internet closes by itself if the program
// freezes or is killed. Other firewalls are not touched; as in every nftables
// table, an accept here does not override another table's drop.
package nft

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// Names of the tables.
const (
	Table      = "anyvpn"       // the kill switch
	SitesTable = "anyvpn_sites" // addresses of protected sites
	DNSTable   = "anyvpn_dns"   // protected names answered by the program
)

// Mark is set on the program's own sockets, which pass the kill switch so that
// the address can be checked while it is closed.
const Mark = 0x41564b53

// Local destinations, allowed (except DNS) when the local network is.
const (
	lan4 = "10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/4, 255.255.255.255"
	lan6 = "fe80::/10, fc00::/7, ff00::/8"
)

// Gate describes the rules of the kill switch.
type Gate struct {
	Open     bool           // traffic passes while the opening is refreshed
	IPv6     bool           // IPv6 passes too
	Lock     []string       // interfaces the traffic may use; empty: any
	Lifetime time.Duration  // how long an opening lasts without a refresh
	AllowLAN bool           // the local network is reachable also while closed
	VPN      []netip.Addr   // servers of the VPN, reachable also while closed
	FWMarks  []uint32       // marks of the packets WireGuard sends to its server
	Direct   []netip.Prefix // networks the VPN routes around its tunnel; they pass an open gate that is locked
}

// Interface reports whether name can be written into a rule.
func Interface(name string) bool {
	if name == "" || len(name) > 15 {
		return false
	}
	for _, c := range name {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("_.-@:", c)) {
			return false
		}
	}
	return true
}

// split separates the families and writes each list as the elements of a set.
func split(ips []netip.Addr) (v4, v6 string) {
	var a, b []string
	sorted := slices.Clone(ips)
	slices.SortFunc(sorted, netip.Addr.Compare)
	for _, ip := range slices.Compact(sorted) {
		switch ip = ip.Unmap().WithZone(""); {
		case ip.Is4():
			a = append(a, ip.String())
		case ip.Is6():
			b = append(b, ip.String())
		}
	}
	return strings.Join(a, ", "), strings.Join(b, ", ")
}

// splitPrefixes writes the networks of each family as the elements of a set.
// They must not overlap; unixnet.Bypass takes care of that.
func splitPrefixes(prefixes []netip.Prefix) (v4, v6 string) {
	var a, b []string
	for _, p := range prefixes {
		p = netip.PrefixFrom(p.Addr().Unmap().WithZone(""), p.Bits()).Masked()
		switch {
		case !p.IsValid():
		case p.Addr().Is4():
			a = append(a, p.String())
		default:
			b = append(b, p.String())
		}
	}
	return strings.Join(a, ", "), strings.Join(b, ", ")
}

func (g Gate) families() []string {
	if g.IPv6 {
		return []string{"ipv4", "ipv6"}
	}
	return []string{"ipv4"}
}

func (g Gate) lifetime() string {
	d := g.Lifetime
	if d < time.Second {
		d = 6 * time.Second
	}
	return fmt.Sprintf("%ds", int(d/time.Second))
}

func (g Gate) lock() string {
	var names []string
	for _, n := range g.Lock {
		if Interface(n) {
			names = append(names, `"`+n+`"`)
		}
	}
	return strings.Join(names, ", ")
}

// Ruleset replaces the table of the kill switch in one transaction.
func (g Gate) Ruleset() string {
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	v4, v6 := split(g.VPN)

	// "table" first, so that "delete" does not fail when it is not there yet
	w("table inet %s", Table)
	w("delete table inet %s", Table)
	w("table inet %s {", Table)
	w("  set gate {")
	w("    type nf_proto")
	w("    flags timeout")
	if g.Open {
		var e []string
		for _, f := range g.families() {
			e = append(e, f+" timeout "+g.lifetime())
		}
		w("    elements = { %s }", strings.Join(e, ", "))
	}
	w("  }")
	// A configured lock without a usable interface must not open everything.
	locked := len(g.Lock) > 0
	pass := func(direction string) {
		switch {
		case !locked:
			w("    meta nfproto @gate accept")
		case g.lock() != "":
			w("    meta nfproto @gate %s { %s } accept", direction, g.lock())
		}
	}
	common := func() {
		for _, m := range g.FWMarks {
			w("    meta mark 0x%08x accept", m)
		}
		if v4 != "" {
			w("    ip daddr { %s } accept", v4)
		}
		if v6 != "" {
			w("    ip6 daddr { %s } accept", v6)
		}
	}

	// What the VPN routes around its tunnel passes while the gate is open and
	// locked, which would otherwise close it. It is its own chain so that the
	// opening, which expires, decides about it, and not a rule that outlives the
	// program.
	d4, d6 := splitPrefixes(g.Direct)
	direct := g.Open && locked && g.lock() != "" && (d4 != "" || d6 != "")
	if direct {
		w("  chain direct {")
		if d4 != "" {
			w("    ip daddr { %s } accept", d4)
		}
		if d6 != "" {
			w("    ip6 daddr { %s } accept", d6)
		}
		w("  }")
	}

	w("  chain output {")
	w("    type filter hook output priority 0; policy drop;")
	w(`    oifname "lo" accept`)
	w("    meta mark 0x%08x accept", Mark)
	// getting and keeping an address on the local network
	w("    udp sport 68 udp dport 67 accept")
	w("    udp sport 546 udp dport 547 accept")
	w("    icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert, mld-listener-report, mld-listener-done, mld2-listener-report } accept")
	if g.AllowLAN {
		// DNS is left out: the router would pass the names on to the Internet.
		// It goes through only while the gate is open, with everything else.
		for _, dst := range []string{"ip daddr { " + lan4 + " }", "ip6 daddr { " + lan6 + " }"} {
			w("    %s meta l4proto != { tcp, udp } accept", dst)
			w("    %s meta l4proto { tcp, udp } th dport != 53 accept", dst)
		}
	}
	common()
	pass("oifname")
	if direct {
		w("    meta nfproto @gate jump direct")
	}
	// new connections fail at once instead of hanging
	w("    meta l4proto tcp tcp flags & (fin | syn | rst | ack) == syn reject with tcp reset")
	w("    meta l4proto udp ct state new reject")
	w("  }")

	// traffic this computer passes on, from containers and virtual machines
	w("  chain forward {")
	w("    type filter hook forward priority 0; policy drop;")
	w("    ip daddr { %s } accept", lan4)
	w("    ip6 daddr { %s } accept", lan6)
	common()
	pass("oifname")
	if locked {
		pass("iifname")
	}
	w("  }")
	w("}")
	return b.String()
}

// Refresh keeps an open gate open for another lifetime.
func (g Gate) Refresh() string {
	var b strings.Builder
	for _, f := range g.families() {
		// an element's timeout can only be renewed by adding it again
		fmt.Fprintf(&b, "add element inet %s gate { %s }\n", Table, f)
		fmt.Fprintf(&b, "delete element inet %s gate { %s }\n", Table, f)
		fmt.Fprintf(&b, "add element inet %s gate { %s timeout %s }\n", Table, f, g.lifetime())
	}
	return b.String()
}

// Delete removes a table, also when it does not exist.
func Delete(table string) string {
	return fmt.Sprintf("table inet %s\ndelete table inet %s\n", table, table)
}

// Sites blocks the addresses of protected sites.
type Sites struct {
	Addresses []netip.Addr
	QUIC      bool         // also all UDP port 443, which ends QUIC connections
	Exempt    []netip.Addr // servers of the VPN
	FWMarks   []uint32
}

// Discard is where protected names point for IPv6 in the hosts file.
const Discard = "100::/64"

// Ruleset replaces the table of the protected sites.
func (s Sites) Ruleset() string {
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	v4, v6 := split(s.Addresses)
	e4, e6 := split(s.Exempt)

	w("table inet %s", SitesTable)
	w("delete table inet %s", SitesTable)
	w("table inet %s {", SitesTable)
	for _, hook := range []string{"output", "forward"} {
		w("  chain %s {", hook)
		w("    type filter hook %s priority -5; policy accept;", hook)
		if hook == "output" {
			w(`    oifname "lo" accept`)
			w("    meta mark 0x%08x accept", Mark)
		}
		for _, m := range s.FWMarks {
			w("    meta mark 0x%08x accept", m)
		}
		if e4 != "" {
			w("    ip daddr { %s } accept", e4)
		}
		if e6 != "" {
			w("    ip6 daddr { %s } accept", e6)
		}
		w("    ip6 daddr %s reject", Discard)
		if v4 != "" {
			w("    ip daddr { %s } reject", v4)
		}
		if v6 != "" {
			w("    ip6 daddr { %s } reject", v6)
		}
		if s.QUIC {
			w("    udp dport 443 reject")
		}
		w("  }")
	}
	w("}")
	return b.String()
}

// Redirect sends the DNS queries meant for the given servers to the program
// listening on port, which answers protected names and passes on the others.
// The program's own queries carry Mark and go through.
func Redirect(servers []netip.Addr, port int) string {
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	v4, v6 := split(servers)

	w("table inet %s", DNSTable)
	w("delete table inet %s", DNSTable)
	w("table inet %s {", DNSTable)
	w("  chain output {")
	w("    type nat hook output priority -100; policy accept;")
	w("    meta mark 0x%08x accept", Mark)
	if v4 != "" {
		w("    ip daddr { %s } udp dport 53 redirect to :%d", v4, port)
		w("    ip daddr { %s } tcp dport 53 redirect to :%d", v4, port)
	}
	if v6 != "" {
		w("    ip6 daddr { %s } udp dport 53 redirect to :%d", v6, port)
		w("    ip6 daddr { %s } tcp dport 53 redirect to :%d", v6, port)
	}
	w("  }")
	w("}")
	return b.String()
}
