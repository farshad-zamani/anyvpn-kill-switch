package sites

import (
	"context"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func query(name string, kind byte) []byte {
	q := []byte{0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, label := range strings.Split(name, ".") {
		q = append(q, byte(len(label)))
		q = append(q, label...)
	}
	return append(q, 0, 0, kind, 0, 1)
}

func protected(name string) (netip.Addr, bool) {
	if _, ok := Match(name, []string{"example.com"}); ok {
		return netip.MustParseAddr(Sink), true
	}
	return netip.Addr{}, false
}

func TestResolverAnswersProtectedAndRefusesOthers(t *testing.T) {
	r := &Resolver{Protected: protected}
	reply := r.Reply(context.Background(), query("a.b.example.com", 1), "udp")
	if reply == nil || reply[7] != 1 || !slices.Equal(reply[len(reply)-4:], []byte{127, 53, 10, 1}) {
		t.Fatalf("%x", reply)
	}
	if reply = r.Reply(context.Background(), query("example.com", 28), "udp"); reply[3]&0x0f != 0 || reply[7] != 0 {
		t.Fatalf("IPv6 answered: %x", reply)
	}
	if reply = r.Reply(context.Background(), query("example.org", 1), "udp"); reply[3]&0x0f != refused || reply[0] != 0x12 {
		t.Fatalf("not refused: %x", reply)
	}
	if r.Reply(context.Background(), []byte{1, 2, 3}, "udp") != nil {
		t.Fatal("answered nonsense")
	}
}

func TestResolverForwardsUDPAndTCP(t *testing.T) {
	// the real server answers every name with 93.184.216.34
	real := &Resolver{Protected: func(string) (netip.Addr, bool) { return netip.MustParseAddr("93.184.216.34"), true }}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go real.ServeUDP(pc)
	go real.ServeTCP(l)

	for network, at := range map[string]string{"udp": pc.LocalAddr().String(), "tcp": l.Addr().String()} {
		upstream := netip.MustParseAddrPort(at)
		front := &Resolver{Protected: protected, Forward: func() []netip.AddrPort { return []netip.AddrPort{upstream} }}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		reply := front.Reply(ctx, query("example.org", 1), network)
		cancel()
		if reply == nil || !slices.Equal(reply[len(reply)-4:], []byte{93, 184, 216, 34}) {
			t.Fatalf("%s: %x", network, reply)
		}
		// the protected names never leave
		reply = front.Reply(context.Background(), query("example.com", 1), network)
		if !slices.Equal(reply[len(reply)-4:], []byte{127, 53, 10, 1}) {
			t.Fatalf("%x", reply)
		}
	}
}

func TestUnixHostsFileAndPins(t *testing.T) {
	own := "127.0.0.1 localhost\n10.0.0.1 mine.test\n"
	blocked := UnixHosts.With(own, []string{"example.com"}, fixed(Sink))
	if strings.Contains(blocked, "\r") || !strings.Contains(blocked, "100:: www.example.com\n") || WithoutBlock(blocked) != own {
		t.Fatalf("%q", blocked)
	}
	pins := map[string][]netip.Addr{"vpn.example.net": {netip.MustParseAddr("203.0.113.5")}}
	pinned := UnixHosts.WithPins(blocked, pins)
	if !strings.HasPrefix(pinned, "203.0.113.5 vpn.example.net # anyvpn-vpn-server\n") || UnixHosts.WithPins(pinned, pins) != pinned {
		t.Fatalf("%q", pinned)
	}
	if got := UnixHosts.WithPins(pinned, nil); got != blocked {
		t.Fatalf("%q", got)
	}
}

func TestLinuxBrowserPolicies(t *testing.T) {
	root := t.TempDir()
	mkdir := func(d string) {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	mkdir("etc/opt/chrome")
	mkdir("etc/firefox/policies")
	own := `{"policies":{}}`
	os.WriteFile(filepath.Join(root, "etc/firefox/policies/policies.json"), []byte(own), 0o644)

	var added []string
	conflicts, err := EnforceLinux(filepath.ToSlash(root), added, func(f string) { added = append(added, f) })
	if err != nil || !slices.Equal(conflicts, []string{"Firefox"}) || !slices.Equal(added, []string{"/etc/opt/chrome/policies/managed/anyvpn.json"}) {
		t.Fatal(conflicts, added, err)
	}
	if got, _ := os.ReadFile(filepath.Join(root, "etc/firefox/policies/policies.json")); string(got) != own {
		t.Fatal("the user's Firefox policies were overwritten")
	}
	if _, err := os.Stat(filepath.Join(root, "etc/chromium")); err == nil {
		t.Fatal("wrote policies for a browser that is not installed")
	}
	left, err := ReleaseLinux(filepath.ToSlash(root), added)
	if err != nil || len(left) != 0 {
		t.Fatal(left, err)
	}
	if _, err := os.Stat(filepath.Join(root, added[0])); err == nil {
		t.Fatal("policy left behind")
	}
}
