package nft

import (
	"net/netip"
	"strings"
	"testing"
	"time"
)

func addrs(s ...string) (out []netip.Addr) {
	for _, a := range s {
		out = append(out, netip.MustParseAddr(a))
	}
	return out
}

func has(t *testing.T, text string, wanted ...string) {
	t.Helper()
	for _, w := range wanted {
		if !strings.Contains(text, w) {
			t.Fatalf("missing %q in:\n%s", w, text)
		}
	}
}

func TestClosedGateOpensNothing(t *testing.T) {
	r := Gate{VPN: addrs("203.0.113.5", "2001:db8::5", "203.0.113.5"), FWMarks: []uint32{0xca6c}}.Ruleset()
	has(t, r, "delete table inet anyvpn", "policy drop", "meta mark 0x41564b53 accept", "meta mark 0x0000ca6c accept",
		"ip daddr { 203.0.113.5 } accept", "ip6 daddr { 2001:db8::5 } accept", "meta nfproto @gate accept")
	if strings.Contains(r, "elements") {
		t.Fatal("a closed gate has an element:\n" + r)
	}
	if strings.Contains(r, "th dport != 53") {
		t.Fatal("local network allowed although it was not asked for")
	}
}

func TestOpenGate(t *testing.T) {
	g := Gate{Open: true, Lifetime: 6 * time.Second}
	has(t, g.Ruleset(), "elements = { ipv4 timeout 6s }")
	g.IPv6 = true
	has(t, g.Ruleset(), "elements = { ipv4 timeout 6s, ipv6 timeout 6s }")
	has(t, g.Refresh(), "add element inet anyvpn gate { ipv4 }\ndelete element inet anyvpn gate { ipv4 }\n"+
		"add element inet anyvpn gate { ipv4 timeout 6s }", "gate { ipv6 timeout 6s }")
}

func TestLockedGateUsesOnlyTheTunnel(t *testing.T) {
	r := Gate{Open: true, Lock: []string{"tun0"}}.Ruleset()
	has(t, r, `meta nfproto @gate oifname { "tun0" } accept`, `meta nfproto @gate iifname { "tun0" } accept`)
	if strings.Contains(r, "@gate accept") {
		t.Fatal("locked gate also passes other interfaces:\n" + r)
	}
	// a name that could change the rules is never written, and then nothing opens
	r = Gate{Open: true, Lock: []string{`x" accept`}}.Ruleset()
	if strings.Contains(r, "@gate") && strings.Contains(r, "accept }") || strings.Contains(r, `x"`) || strings.Contains(r, "@gate accept") {
		t.Fatal(r)
	}
}

func prefixes(s ...string) (out []netip.Prefix) {
	for _, p := range s {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}

// What a VPN keeps outside its tunnel passes the open, locked gate: through the
// same expiring opening, so that it closes with everything else.
func TestDirectNetworksPassTheLockedGate(t *testing.T) {
	direct := prefixes("5.160.0.0/16", "185.2.12.0/22", "2a01:4f8::/32")
	g := Gate{Open: true, Lock: []string{"wg0"}, Direct: direct}
	r := g.Ruleset()
	has(t, r, "chain direct {", "ip daddr { 5.160.0.0/16, 185.2.12.0/22 } accept", "ip6 daddr { 2a01:4f8::/32 } accept",
		"meta nfproto @gate jump direct", `meta nfproto @gate oifname { "wg0" } accept`)
	if strings.Index(r, "jump direct") < strings.Index(r, `oifname { "wg0" }`) || strings.Index(r, "jump direct") > strings.Index(r, "reject") {
		t.Fatal("the jump is not among the passes, before the refusals:\n" + r)
	}
	for name, other := range map[string]Gate{
		"closed":   {Lock: []string{"wg0"}, Direct: direct},
		"no lock":  {Open: true, Direct: direct},
		"bad lock": {Open: true, Lock: []string{`x" accept`}, Direct: direct},
		"nothing":  {Open: true, Lock: []string{"wg0"}},
	} {
		if r := other.Ruleset(); strings.Contains(r, "direct") {
			t.Fatalf("%s: the direct networks pass:\n%s", name, r)
		}
	}
}

func TestLocalNetworkKeepsDNSClosed(t *testing.T) {
	r := Gate{AllowLAN: true}.Ruleset()
	has(t, r, "th dport != 53 accept", "meta l4proto != { tcp, udp } accept")
	for _, line := range strings.Split(r, "\n") {
		if strings.Contains(line, "10.0.0.0/8") && strings.HasPrefix(line, "    ip daddr") &&
			strings.Contains(line, "tcp, udp") && !strings.Contains(line, "!=") {
			t.Fatal("DNS to the local network is open: " + line)
		}
	}
}

func TestInterfaceNames(t *testing.T) {
	for name, want := range map[string]bool{"eth0": true, "wg-de.1": true, "tun0": true, "": false,
		"a b": false, `a"`: false, "abcdefghijklmnop": false, "a;b": false} {
		if Interface(name) != want {
			t.Fatal(name)
		}
	}
}

func TestSitesAndRedirect(t *testing.T) {
	r := Sites{Addresses: addrs("198.51.100.7", "2001:db8::7"), QUIC: true, Exempt: addrs("203.0.113.5")}.Ruleset()
	has(t, r, "ip daddr { 198.51.100.7 } reject", "ip6 daddr { 2001:db8::7 } reject", "udp dport 443 reject",
		"ip daddr { 203.0.113.5 } accept", "ip6 daddr 100::/64 reject")
	if strings.Index(r, "203.0.113.5") > strings.Index(r, "udp dport 443") {
		t.Fatal("the VPN server is not excepted before QUIC is blocked")
	}
	r = Redirect(addrs("127.0.0.53", "192.168.1.1", "fe80::1"), 5353)
	has(t, r, "ip daddr { 127.0.0.53, 192.168.1.1 } udp dport 53 redirect to :5353", "ip6 daddr { fe80::1 } tcp dport 53 redirect to :5353")
	has(t, Delete(DNSTable), "delete table inet anyvpn_dns")
}
