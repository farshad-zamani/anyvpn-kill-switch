package pf

import (
	"net/netip"
	"strings"
	"testing"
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

// Every pass must be stateless, or a connection would outlive a closed gate.
func stateless(t *testing.T, rules string) {
	t.Helper()
	for _, line := range strings.Split(strings.TrimSpace(rules), "\n") {
		if strings.HasPrefix(line, "pass") && !strings.HasSuffix(line, " no state") {
			t.Fatal("keeps state: " + line)
		}
	}
	if !strings.HasSuffix(rules, "block return out quick all\n") {
		t.Fatal("does not end by blocking:\n" + rules)
	}
}

func TestClosedGate(t *testing.T) {
	r := Gate{Group: "_anyvpn", VPN: addrs("203.0.113.5", "2001:db8::5")}.Rules()
	stateless(t, r)
	has(t, r, "table <anyvpn_vpn> const { 203.0.113.5, 2001:db8::5 }", "group _anyvpn", "to <anyvpn_vpn>")
	if strings.Contains(r, "inet all") || strings.Contains(r, "port != 53") {
		t.Fatal(r)
	}
}

func TestOpenGate(t *testing.T) {
	r := Gate{Open: true}.Rules()
	stateless(t, r)
	has(t, r, "pass out quick inet proto tcp all flags any no state", "pass out quick inet all no state")
	if strings.Contains(r, "inet6 all") {
		t.Fatal("IPv6 passes although only IPv4 was accepted:\n" + r)
	}
	r = Gate{Open: true, IPv6: true, Lock: []string{"utun4"}, AllowLAN: true}.Rules()
	stateless(t, r)
	has(t, r, "pass out quick on { utun4 } inet all no state", "pass out quick on { utun4 } inet6 all no state", "port != 53")
	r = Gate{Open: true, Lock: []string{"bad name"}}.Rules()
	if strings.Contains(r, "inet all") {
		t.Fatal("an unusable lock opened everything:\n" + r)
	}
}

func prefixes(s ...string) (out []netip.Prefix) {
	for _, p := range s {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}

// A VPN that keeps a country outside its tunnel: with the lock on, that country
// must still open, and nothing else may leave but through the tunnel.
func TestDirectNetworks(t *testing.T) {
	direct := prefixes("5.160.0.0/16", "185.2.12.0/22", "2a01:4f8::/32")
	g := Gate{Open: true, Lock: []string{"utun4"}, Direct: direct}
	r := g.Rules()
	stateless(t, r)
	has(t, r, "table <anyvpn_direct4> const { 5.160.0.0/16, 185.2.12.0/22 }",
		"pass out quick inet proto tcp from any to <anyvpn_direct4> flags any no state",
		"pass out quick inet from any to <anyvpn_direct4> no state",
		"pass out quick on { utun4 } inet all no state")
	if strings.Contains(r, "direct6") {
		t.Fatal("IPv6 passes although only IPv4 was accepted:\n" + r)
	}
	g.IPv6 = true
	has(t, g.Rules(), "table <anyvpn_direct6> const { 2a01:4f8::/32 }", "pass out quick inet6 from any to <anyvpn_direct6> no state")

	// the networks are no reason to open anything else
	for name, other := range map[string]Gate{
		"closed":      {Lock: []string{"utun4"}, Direct: direct},
		"closed lock": {Group: "_anyvpn", Direct: direct},
		"no lock":     {Open: true, Direct: direct},
		"bad lock":    {Open: true, Lock: []string{"bad name"}, Direct: direct},
	} {
		if r := other.Rules(); strings.Contains(r, "direct") {
			t.Fatalf("%s: the direct networks pass:\n%s", name, r)
		}
	}
	if r := (Gate{Open: true, Lock: []string{"bad name"}, Direct: direct}).Rules(); strings.Contains(r, "inet all") {
		t.Fatal("an unusable lock opened everything:\n" + r)
	}
	// nothing there: the rules are the same as without the feature
	if got, want := (Gate{Open: true, Lock: []string{"utun4"}}).Rules(), (Gate{Open: true, Lock: []string{"utun4"}, Direct: []netip.Prefix{{}}}).Rules(); got != want {
		t.Fatalf("an empty prefix changed the rules:\n%s\n%s", got, want)
	}
}

func TestSitesOnlyBlock(t *testing.T) {
	r := Sites{Addresses: addrs("198.51.100.7", "203.0.113.5"), QUIC: true, Exempt: addrs("203.0.113.5")}.Rules()
	if strings.Contains(r, "pass") {
		t.Fatal("a pass in the sites anchor goes around the kill switch:\n" + r)
	}
	has(t, r, "table <anyvpn_sites> const { 198.51.100.7 }", "to ! <anyvpn_exempt> port 443")
}
