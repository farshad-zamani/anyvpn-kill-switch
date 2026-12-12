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

// A pass holds no state, or a connection would outlive a closed gate. The two
// that do are what the program always needs, closed or open: its own checks and
// the servers of the VPN, whose answers must find their way back.
func stateless(t *testing.T, rules string) {
	t.Helper()
	for _, line := range strings.Split(strings.TrimSpace(rules), "\n") {
		if !strings.HasPrefix(line, "pass") || strings.HasSuffix(line, " no state") {
			continue
		}
		if !strings.HasPrefix(line, "pass out quick ") || !strings.HasSuffix(line, " keep state") ||
			!(strings.Contains(line, " group ") || strings.Contains(line, "<anyvpn_vpn>")) {
			t.Fatal("keeps state: " + line)
		}
	}
}

// Closing is final, opening is not: the rules of another firewall that follow
// these may still block what the open gate passes, and make its states.
func opening(t *testing.T, rules string) {
	t.Helper()
	for _, line := range strings.Split(strings.TrimSpace(rules), "\n") {
		if strings.HasPrefix(line, "pass out quick") && !strings.HasSuffix(line, " keep state") {
			// the few exceptions are narrow; none of them opens "all" or a country
			for _, wide := range []string{" inet all", " inet6 all", "<anyvpn_direct"} {
				if strings.Contains(line, wide) {
					t.Fatal("opening ends the search: " + line)
				}
			}
		}
	}
}

func lines(rules string) []string { return strings.Split(strings.TrimSpace(rules), "\n") }

func index(t *testing.T, rules, line string) int {
	t.Helper()
	for i, l := range lines(rules) {
		if l == line {
			return i
		}
	}
	t.Fatalf("missing %q in:\n%s", line, rules)
	return -1
}

func TestClosedGate(t *testing.T) {
	r := Gate{Group: "_anyvpn", VPN: addrs("203.0.113.5", "2001:db8::5")}.Rules()
	stateless(t, r)
	if !strings.HasSuffix(r, "block return out quick all\n") {
		t.Fatal("does not end by blocking:\n" + r)
	}
	has(t, r, "table <anyvpn_vpn> const { 203.0.113.5, 2001:db8::5 }", "group _anyvpn", "to <anyvpn_vpn>")
	if strings.Contains(r, "inet all") || strings.Contains(r, "port != 53") {
		t.Fatal(r)
	}
	// what the program needs gets its answers back through a firewall that follows
	has(t, r,
		"pass out quick proto tcp all group _anyvpn flags S/SA keep state",
		"pass out quick proto tcp all group _anyvpn flags any no state",
		"pass out quick proto udp all group _anyvpn keep state",
		"pass out quick proto tcp from any to <anyvpn_vpn> flags S/SA keep state",
		"pass out quick proto tcp from any to <anyvpn_vpn> flags any no state",
		"pass out quick from any to <anyvpn_vpn> keep state")
}

func TestOpenGate(t *testing.T) {
	r := Gate{Open: true}.Rules()
	stateless(t, r)
	opening(t, r)
	has(t, r, "pass out inet proto tcp all flags any no state", "pass out inet all no state", "block return out quick inet6 all")
	if strings.Contains(r, "pass out inet6") || strings.Contains(r, "block return out all") {
		t.Fatal("IPv6 passes although only IPv4 was accepted, or everything is blocked:\n" + r)
	}
	r = Gate{Open: true, IPv6: true}.Rules()
	has(t, r, "pass out inet all no state", "pass out inet6 all no state")
	if strings.Contains(r, "block") {
		t.Fatal("nothing is to be blocked here:\n" + r)
	}
	r = Gate{Open: true, IPv6: true, Lock: []string{"utun4"}, AllowLAN: true}.Rules()
	stateless(t, r)
	opening(t, r)
	has(t, r, "pass out on { utun4 } inet all no state", "pass out on { utun4 } inet6 all no state", "port != 53")
	// everything else is blocked first: the passes that follow take back only the tunnel
	if index(t, r, "block return out all") > index(t, r, "pass out on { utun4 } inet all no state") {
		t.Fatal("the pass comes before the block that would cancel it:\n" + r)
	}
	r = Gate{Open: true, Lock: []string{"bad name"}}.Rules()
	if strings.Contains(r, "inet all") || !strings.HasSuffix(r, "block return out quick all\n") {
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
	opening(t, r)
	has(t, r, "table <anyvpn_direct4> const { 5.160.0.0/16, 185.2.12.0/22 }",
		"pass out inet proto tcp from any to <anyvpn_direct4> flags any no state",
		"pass out inet from any to <anyvpn_direct4> no state",
		"pass out on { utun4 } inet all no state")
	if strings.Contains(r, "direct6") {
		t.Fatal("IPv6 passes although only IPv4 was accepted:\n" + r)
	}
	g.IPv6 = true
	has(t, g.Rules(), "table <anyvpn_direct6> const { 2a01:4f8::/32 }", "pass out inet6 from any to <anyvpn_direct6> no state")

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
