// Package pf writes the packet filter rules of the kill switch on macOS. It only
// builds the text given to "pfctl -a <anchor> -f -".
//
// The rules live in anchors below com.apple/, which the standard /etc/pf.conf
// evaluates, so the file does not have to be changed. Every pass is "no state":
// with a state, a connection would keep passing after the gate has closed.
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
	IPv6     bool         // IPv6 passes too
	Lock     []string     // interfaces the traffic may use; empty: any
	Group    string       // group of the program itself, which always passes
	AllowLAN bool         // the local network is reachable also while closed
	VPN      []netip.Addr // servers of the VPN, reachable also while closed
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

// pass lets what matches through without a state. TCP needs its own rule, which
// matches every packet and not only the first of a connection.
func pass(b *strings.Builder, interfaces []string, family, tail string) {
	on := ""
	if len(interfaces) > 0 {
		on = "on { " + strings.Join(interfaces, ", ") + " } "
	}
	if family != "" {
		family += " "
	}
	fmt.Fprintf(b, "pass out quick %s%sproto tcp %s flags any no state\n", on, family, tail)
	fmt.Fprintf(b, "pass out quick %s%s%s no state\n", on, family, tail)
}

// Rules is the content of the anchor of the kill switch.
func (g Gate) Rules() string {
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	ips := sorted(g.VPN)
	if len(ips) > 0 {
		b.WriteString(table("anyvpn_vpn", ips))
	}
	w("pass out quick on lo0 all no state")
	// getting and keeping an address on the local network
	w("pass out quick inet proto udp from any port 68 to any port 67 no state")
	w("pass out quick inet6 proto udp from any port 546 to any port 547 no state")
	w("pass out quick inet6 proto ipv6-icmp all icmp6-type { 130, 131, 132, 133, 135, 136, 143 } no state")
	if g.Group != "" {
		// the program's own checks
		w("pass out quick proto tcp all flags any group %s no state", g.Group)
		w("pass out quick proto udp all group %s no state", g.Group)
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
		pass(&b, nil, "", "from any to <anyvpn_vpn>")
	}
	if g.Open {
		var on []string
		for _, n := range g.Lock {
			if Interface(n) {
				on = append(on, n)
			}
		}
		// a configured lock without a usable interface opens nothing
		if len(g.Lock) == 0 || len(on) > 0 {
			pass(&b, on, "inet", "all")
			if g.IPv6 {
				pass(&b, on, "inet6", "all")
			}
		}
	}
	w("block return out quick all")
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
