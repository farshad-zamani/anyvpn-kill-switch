//go:build darwin

package pf

import (
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// The real pfctl has the last word on the rules, not our expectations of it.
// They are loaded into an anchor that is not below com.apple, which no traffic
// meets. Needs root; CI runs it with sudo. The group is one every Mac has: the
// program creates its own only when the service starts.
func TestRealPfctlReadsTheRules(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	const anchor = "anyvpn-test"
	t.Cleanup(func() { exec.Command("/sbin/pfctl", "-a", anchor, "-F", "all").Run() })

	var many []netip.Prefix
	for i := 0; i < 4096; i++ {
		many = append(many, netip.PrefixFrom(netip.AddrFrom4([4]byte{20 + byte(i>>16), byte(i >> 8), byte(i), 0}), 24))
	}
	direct := append(prefixes("5.160.0.0/16", "185.2.12.0/22", "2a01:4f8::/32", "2a02:1234::/29"), many...)
	servers := addrs("203.0.113.5", "2001:db8::5")
	// pfctl refuses an interface that does not exist: lo0 always does, en0 nearly always
	lock := []string{"lo0"}
	if _, err := net.InterfaceByName("en0"); err == nil {
		lock = append(lock, "en0")
	}
	for _, c := range []struct {
		name  string
		rules string
	}{
		{"closed", Gate{Group: "wheel", VPN: servers, AllowLAN: true}.Rules()},
		{"open", Gate{Open: true, Group: "wheel", VPN: servers}.Rules()},
		{"open, IPv6", Gate{Open: true, IPv6: true, Group: "wheel", VPN: servers, AllowLAN: true}.Rules()},
		{"locked", Gate{Open: true, IPv6: true, Group: "wheel", VPN: servers, Lock: lock}.Rules()},
		{"sites", Sites{Addresses: addrs("198.51.100.7"), QUIC: true, Exempt: servers}.Rules()},
		{"locked, networks outside the tunnel, IPv6", Gate{Open: true, IPv6: true, Group: "wheel", VPN: servers, Lock: lock[:1], Direct: direct}.Rules()},
		{"locked, networks outside the tunnel", Gate{Open: true, Group: "wheel", Lock: lock[:1], Direct: direct}.Rules()},
	} {
		cmd := exec.Command("/sbin/pfctl", "-a", anchor, "-f", "-")
		cmd.Stdin = strings.NewReader(c.rules)
		if out, err := cmd.CombinedOutput(); err != nil {
			head := c.rules
			if len(head) > 1500 {
				head = head[:1500] + " …"
			}
			t.Fatalf("%s: pfctl refused the rules: %v\n%s\n%s", c.name, err, out, head)
		}
		if out, err := exec.Command("/sbin/pfctl", "-a", anchor, "-sr").CombinedOutput(); err != nil || strings.TrimSpace(string(out)) == "" {
			t.Fatalf("%s: nothing was loaded: %v\n%s", c.name, err, out)
		}
	}
	// the last rules are in place with their table of networks
	out, err := exec.Command("/sbin/pfctl", "-a", anchor, "-t", "anyvpn_direct4", "-T", "show").CombinedOutput()
	if err != nil || !strings.Contains(string(out), "5.160.0.0/16") || strings.Count(string(out), "\n") < 4000 {
		t.Fatalf("the table of the networks outside the tunnel is not as written: %v\n%.300s", err, out)
	}
	rules, _ := exec.Command("/sbin/pfctl", "-a", anchor, "-sr").CombinedOutput()
	if !strings.Contains(string(rules), "<anyvpn_direct4>") {
		t.Fatalf("no rule uses the table:\n%s", rules)
	}
}
