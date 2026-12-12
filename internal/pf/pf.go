// Package pf writes the packet filter rules of the kill switch on macOS. It only
// builds the text given to "pfctl -a <anchor> -f -".
//
// The rules live in anchors below com.apple/, which the standard /etc/pf.conf
// evaluates, so the file does not have to be changed.
//
// What closes is "quick": nothing that follows can open it again. What opens is
// not: the rules of another firewall that come after these anchors (the firewall
// of a VPN, for example) keep the last word on what leaves, and make their own
// states, so that the answers come back through them. A pass that ended the
// search would leave the answers of a TCP connection without a state, and such a
// firewall drops them. Only what the program always needs passes for good: its
// own checks and the servers of the VPN. Those keep a state, because their
// answers must find the way back as well; both pass also while the gate is closed,
// so that no state of theirs outlives it. The other passes hold no state: a
// connection would keep passing after the gate has closed.
package pf

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// Anchors of the program. Anchors are evaluated in the order of their names, and
// the sites come first, so that an open gate cannot pass a protected site.
const (
	Anchor      = "com.apple/250.anyvpn"
	SitesAnchor = "com.apple/249.anyvpn-sites"
	MainAnchor  = `anchor "com.apple/*"` // what the main rules must contain
)

const (
	lan4 = "{ 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/4, 255.255.255.255 }"
	lan6 = "{ fe80::/10, fc00::/7, ff00::/8 }"
)

// Gate describes the rules of the kill switch.
type Gate struct {
	Open     bool
	IPv6     bool           // IPv6 passes too
	Lock     []string       // interfaces the traffic may use; empty: any
	Group    string         // group of the program itself, which always passes
	AllowLAN bool           // the local network is reachable also while closed
	VPN      []netip.Addr   // servers of the VPN, reachable also while closed
	Direct   []netip.Prefix // networks the VPN routes around its tunnel; they pass an open gate that is locked
}

// Interface reports whether name can be written into a rule.
func Interface(name string) bool {
	if name == "" || len(name) > 15 {
		return false
	}
	for _, c := range name {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c >= 'A' && c <= 'Z') {
			return false
		}
	}
	return true
}

func sorted(ips []netip.Addr) []netip.Addr {
	out := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		if ip.IsValid() {
			out = append(out, ip.Unmap().WithZone(""))
		}
	}
	slices.SortFunc(out, netip.Addr.Compare)
	return slices.Compact(out)
}

func table(name string, ips []netip.Addr) string {
	var s []string
	for _, ip := range ips {
		s = append(s, ip.String())
	}
	return fmt.Sprintf("table <%s> const { %s }\n", name, strings.Join(s, ", "))
}

// pass lets what matches through, without a state and without ending the search:
// what follows may still block it. TCP needs its own rule, which matches every
// packet and not only the first of a connection.
func pass(b *strings.Builder, interfaces []string, family, tail string) {
	on := ""
	if len(interfaces) > 0 {
		on = "on { " + strings.Join(interfaces, ", ") + " } "
	}
	if family != "" {
		family += " "
	}
	fmt.Fprintf(b, "pass out %s%sproto tcp %s flags any no state\n", on, family, tail)
	fmt.Fprintf(b, "pass out %s%s%s no state\n", on, family, tail)
}

// always passes what the program needs at all times, for good, with a state for
// every flow that starts: the answers of a TCP connection come back only if they
// find one. What has no state yet, a connection that began before the rules were
// loaded, passes as well.
func always(b *strings.Builder, proto, tail string) {
	switch proto {
	case "tcp":
		fmt.Fprintf(b, "pass out quick proto tcp %s flags S/SA keep state\n", tail)
		fmt.Fprintf(b, "pass out quick proto tcp %s flags any no state\n", tail)
	case "udp":
		fmt.Fprintf(b, "pass out quick proto udp %s keep state\n", tail)
	default:
		fmt.Fprintf(b, "pass out quick %s keep state\n", tail)
	}
}

// networks writes the prefixes of one family as a table.
func networks(name string, prefixes []netip.Prefix) string {
	var s []string
	for _, p := range prefixes {
		s = append(s, p.String())
	}
	return fmt.Sprintf("table <%s> const { %s }\n", name, strings.Join(s, ", "))
}

// direct splits the networks the VPN routes around its tunnel by family.
func direct(prefixes []netip.Prefix) (v4, v6 []netip.Prefix) {
	for _, p := range prefixes {
		p = netip.PrefixFrom(p.Addr().Unmap().WithZone(""), p.Bits()).Masked()
		switch {
		case !p.IsValid():
		case p.Addr().Is4():
			v4 = append(v4, p)
		case p.Addr().Is6():
			v6 = append(v6, p)
		}
	}
	return v4, v6
}

// Rules is the content of the anchor of the kill switch.
func (g Gate) Rules() string {
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	ips := sorted(g.VPN)
	if len(ips) > 0 {
		b.WriteString(table("anyvpn_vpn", ips))
	}
	// With a lock, the networks the VPN keeps outside its tunnel (a country it
	// reaches directly, for example) must still pass, or they would not open.
	var on []string
	if g.Open {
		for _, n := range g.Lock {
			if Interface(n) {
				on = append(on, n)
			}
		}
	}
	var direct4, direct6 []netip.Prefix
	if len(on) > 0 {
		direct4, direct6 = direct(g.Direct)
		if !g.IPv6 {
			direct6 = nil
		}
		if len(direct4) > 0 {
			b.WriteString(networks("anyvpn_direct4", direct4))
		}
		if len(direct6) > 0 {
			b.WriteString(networks("anyvpn_direct6", direct6))
		}
	}
	w("pass out quick on lo0 all no state")
	// getting and keeping an address on the local network
	w("pass out quick inet proto udp from any port 68 to any port 67 no state")
	w("pass out quick inet6 proto udp from any port 546 to any port 547 no state")
	w("pass out quick inet6 proto ipv6-icmp all icmp6-type { 130, 131, 132, 133, 135, 136, 143 } no state")
	if g.Group != "" {
		// the program's own checks
		always(&b, "tcp", "all group "+g.Group)
		always(&b, "udp", "all group "+g.Group)
	}
	if g.AllowLAN {
		// DNS is left out: the router would pass the names on to the Internet
		w("pass out quick inet proto { icmp, igmp } from any to %s no state", lan4)
		w("pass out quick inet6 proto ipv6-icmp from any to %s no state", lan6)
		for _, f := range []struct{ family, to string }{{"inet", lan4}, {"inet6", lan6}} {
			w("pass out quick %s proto tcp from any to %s port != 53 flags any no state", f.family, f.to)
			w("pass out quick %s proto udp from any to %s port != 53 no state", f.family, f.to)
		}
	}
	if len(ips) > 0 {
		always(&b, "tcp", "from any to <anyvpn_vpn>")
		always(&b, "", "from any to <anyvpn_vpn>")
	}
	// a configured lock without a usable interface opens nothing
	if !g.Open || (len(g.Lock) > 0 && len(on) == 0) {
		w("block return out quick all")
		return b.String()
	}
	if !g.IPv6 {
		w("block return out quick inet6 all")
	}
	if len(g.Lock) > 0 {
		// everything but the tunnel is blocked, unless a rule that follows passes it
		w("block return out all")
	}
	pass(&b, on, "inet", "all")
	if g.IPv6 {
		pass(&b, on, "inet6", "all")
	}
	if len(direct4) > 0 {
		pass(&b, nil, "inet", "from any to <anyvpn_direct4>")
	}
	if len(direct6) > 0 {
		pass(&b, nil, "inet6", "from any to <anyvpn_direct6>")
	}
	return b.String()
}

// Sites blocks the addresses of protected sites. It holds block rules only: a
// pass here would take the packet past the kill switch.
type Sites struct {
	Addresses []netip.Addr
	QUIC      bool         // also all UDP port 443, which ends QUIC connections
	Exempt    []netip.Addr // servers of the VPN
}

// Rules is the content of the anchor of the protected sites.
func (s Sites) Rules() string {
	var b strings.Builder
	exempt := sorted(s.Exempt)
	ips := slices.DeleteFunc(sorted(s.Addresses), func(a netip.Addr) bool { return slices.Contains(exempt, a) })
	if len(ips) > 0 {
		b.WriteString(table("anyvpn_sites", ips))
	}
	if len(exempt) > 0 && s.QUIC {
		b.WriteString(table("anyvpn_exempt", exempt))
	}
	b.WriteString("block return out quick inet6 from any to 100::/64\n")
	if len(ips) > 0 {
		b.WriteString("block return out quick from any to <anyvpn_sites>\n")
	}
	if s.QUIC {
		to := "any"
		if len(exempt) > 0 {
			to = "! <anyvpn_exempt>"
		}
		fmt.Fprintf(&b, "block return out quick proto udp from any to %s port 443\n", to)
	}
	return b.String()
}
