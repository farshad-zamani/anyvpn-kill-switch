package unixnet

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func addrs(s ...string) (out []netip.Addr) {
	for _, a := range s {
		out = append(out, netip.MustParseAddr(a))
	}
	return out
}

func TestWireGuard(t *testing.T) {
	out := "wg0\tAAAA=\t203.0.113.5:51820\nwg0\tBBBB=\t[2001:db8::5]:51820\nwg1\tCCCC=\t(none)\n"
	if got := Endpoints(out); !slices.Equal(got, addrs("203.0.113.5", "2001:db8::5")) {
		t.Fatal(got)
	}
	if got := Marks("wg0\t0xca6c\nwg1\toff\nwg2\t0xca6c\n"); !slices.Equal(got, []uint32{0xca6c}) {
		t.Fatal(got)
	}
}

func TestLinuxHostRoutes(t *testing.T) {
	routes := Linux([]byte(`[
	 {"dst":"default","gateway":"192.168.1.1","dev":"wlan0","metric":600},
	 {"dst":"0.0.0.0/1","gateway":"10.8.0.1","dev":"tun0"},
	 {"dst":"203.0.113.5","gateway":"192.168.1.1","dev":"wlan0"},
	 {"dst":"1.1.1.1","gateway":"192.168.1.1","dev":"wlan0"},
	 {"dst":"192.168.1.1","gateway":"192.168.1.1","dev":"wlan0"},
	 {"dst":"192.168.1.0/24","dev":"wlan0"},
	 {"dst":"203.0.113.9","gateway":"10.8.0.1","dev":"tun0"},
	 {"dst":"203.0.113.8","gateway":"192.168.1.1","dev":"wlan0","table":"220"},
	 {"dst":"127.0.0.1","dev":"lo","type":"local","table":"local"},
	 {"dst":"198.51.100.53","gateway":"192.168.1.1","dev":"wlan0"}
	]`))
	tunnel := func(d string) bool { return strings.HasPrefix(d, "tun") }
	if got := HostRoutes(routes, tunnel, addrs("198.51.100.53")); !slices.Equal(got, addrs("203.0.113.5")) {
		t.Fatal(got)
	}
	if Linux([]byte("nonsense")) != nil {
		t.Fatal("nonsense read")
	}
}

func TestMacHostRoutes(t *testing.T) {
	routes := Mac(`Routing tables

Internet:
Destination        Gateway            Flags        Netif Expire
default            192.168.1.1        UGScg          en0
default            link#17            UCSIg        utun4
127                127.0.0.1          UCS            lo0
203.0.113.5        192.168.1.1        UGHS           en0
192.168.1.1        a4:2b:8c:0:1:2     UHLWIir        en0   1175
192.168.1.20       a4:2b:8c:0:1:3     UHLWI          en0
203.0.113.7        10.8.0.1           UGHS         utun4
`)
	tunnel := func(d string) bool { return strings.HasPrefix(d, "utun") }
	if got := HostRoutes(routes, tunnel, nil); !slices.Equal(got, addrs("203.0.113.5")) {
		t.Fatal(got)
	}
}

func prefixes(s ...string) (out []netip.Prefix) {
	for _, p := range s {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}

func TestMacBypass(t *testing.T) {
	routes := Mac(`Routing tables

Internet:
Destination        Gateway            Flags        Netif Expire
default            192.168.1.1        UGScg          en0
0/1                10.8.0.5           UGSc         utun4
128.0/1            10.8.0.5           UGSc         utun4
5.160/16           192.168.1.1        UGSc           en0
31.2.128/17        192.168.1.1        UGSc           en0
185.2.12/22        192.168.1.1        UGSc           en0
80.191.0.0/16      192.168.1.1        UGSc           en0
203.0.113.5        192.168.1.1        UGHS           en0
10.8.0.5           10.8.0.5           UH           utun4
127                127.0.0.1          UCS            lo0
169.254            link#4             UCS            en0      !
192.168.1          link#4             UCS            en0      !
192.168.1.1/32     link#4             UCS            en0      !
192.168.1.20       a4:2b:8c:0:1:3     UHLWI          en0
198.51.100.0/24    192.168.1.1        UGScI          en0
224.0.0/4          link#4             UmCS           en0      !
10.9/16            10.8.0.5           UGSc         utun4
172.16/12          192.168.1.1        UGSc           en0
2/7                192.168.1.1        UGSc           en0
255.255.255.255/32 link#4             UCS            en0      !

Internet6:
Destination                             Gateway                         Flags         Netif Expire
default                                 fe80::1%en0                     UGcg            en0
default                                 fe80::%utun4                    UGcIg         utun4
2a01:4f8::/32                           fe80::1%en0                     UGSc            en0
2001:db8::1                             fe80::1%en0                     UGHS            en0
fe80::%lo0/64                           fe80::1%lo0                     UcI             lo0
ff02::%en0/32                           link#4                          UmCI            en0
`)
	tunnel := func(d string) bool { return strings.HasPrefix(d, "utun") }
	want := prefixes("5.160.0.0/16", "31.2.128.0/17", "80.191.0.0/16", "172.16.0.0/12", "185.2.12.0/22", "2a01:4f8::/32")
	got := Bypass(routes, tunnel)
	slices.SortFunc(got, func(a, b netip.Prefix) int { return strings.Compare(a.String(), b.String()) })
	slices.SortFunc(want, func(a, b netip.Prefix) int { return strings.Compare(a.String(), b.String()) })
	if !slices.Equal(got, want) {
		t.Fatalf("got %v\nwant %v", got, want)
	}
}

func TestLinuxBypass(t *testing.T) {
	routes := Linux([]byte(`[
	 {"dst":"default","gateway":"192.168.1.1","dev":"wlan0"},
	 {"dst":"0.0.0.0/1","gateway":"10.8.0.1","dev":"tun0"},
	 {"dst":"5.160.0.0/16","gateway":"192.168.1.1","dev":"wlan0"},
	 {"dst":"5.160.4.0/24","gateway":"192.168.1.1","dev":"wlan0"},
	 {"dst":"5.160.0.0/16","gateway":"192.168.1.254","dev":"eth1"},
	 {"dst":"185.2.12.0/22","gateway":"192.168.1.1","dev":"wlan0"},
	 {"dst":"185.2.13.0/24","gateway":"192.168.1.1","dev":"wlan0"},
	 {"dst":"185.2.16.0/24","gateway":"192.168.1.1","dev":"wlan0"},
	 {"dst":"5.200.0.0/16","gateway":"10.8.0.1","dev":"tun0"},
	 {"dst":"203.0.113.5","gateway":"192.168.1.1","dev":"wlan0"},
	 {"dst":"192.168.1.0/24","dev":"wlan0"},
	 {"dst":"198.51.100.0/24","gateway":"192.168.1.1","dev":"wlan0","table":"220"},
	 {"dst":"2a01:4f8::/32","gateway":"fe80::1","dev":"wlan0"},
	 {"dst":"128.0.0.0/2","gateway":"192.168.1.1","dev":"wlan0"}
	]`))
	tunnel := func(d string) bool { return strings.HasPrefix(d, "tun") }
	// 5.160.4.0/24 and 185.2.13.0/24 lie inside others and are left out; 185.2.16.0/24 does not
	want := prefixes("5.160.0.0/16", "185.2.12.0/22", "185.2.16.0/24", "2a01:4f8::/32")
	if got := Bypass(routes, tunnel); !slices.Equal(got, want) {
		t.Fatalf("got %v\nwant %v", got, want)
	}
}

// macOS leaves the length out when it is the natural one, and the zero parts of
// an address out always.
func TestDestination(t *testing.T) {
	for in, want := range map[string]string{
		"5.160/16": "5.160.0.0/16", "185.2.12/22": "185.2.12.0/22", "10/8": "10.0.0.0/8", "10": "10.0.0.0/8",
		"169.254": "169.254.0.0/16", "192.168.1": "192.168.1.0/24", "192.168": "192.168.0.0/24", "192.168.1.1/32": "192.168.1.1/32",
		"203.0.113.5": "203.0.113.5/32", "1.2.3.0/24": "1.2.3.0/24", "2a01:4f8::/32": "2a01:4f8::/32",
		"fe80::%lo0/64": "fe80::/64", "2001:db8::1": "2001:db8::1/128",
	} {
		got, ok := destination(in)
		if !ok || got != netip.MustParsePrefix(want) {
			t.Errorf("%q: got %v %v, want %s", in, got, ok, want)
		}
	}
	// what it would not write that way is not guessed
	for _, in := range []string{"", "default", "link#4", "10.1", "1.2.3.4.5", "5.160/x", "5.160/40", "300.1/16", "240", "a4:2b:8c:0:1:2"} {
		if got, ok := destination(in); ok {
			t.Errorf("%q: read as %v", in, got)
		}
	}
}

func TestBypassIsBounded(t *testing.T) {
	var routes []Route
	for i := 0; i < maxBypass+500; i++ {
		routes = append(routes, Route{Destination: netip.AddrFrom4([4]byte{20 + byte(i>>16), byte(i >> 8), byte(i), 0}).String() + "/24",
			Gateway: "192.168.1.1", Device: "wlan0"})
	}
	if got := Bypass(routes, func(string) bool { return false }); len(got) != maxBypass {
		t.Fatal(len(got))
	}
}

func TestXfrmPeers(t *testing.T) {
	out := "src 192.168.1.20 dst 203.0.113.40\n\tproto esp spi 0x1 mode tunnel\nsrc 203.0.113.40 dst 192.168.1.20\n"
	local := func(a netip.Addr) bool { return a == netip.MustParseAddr("192.168.1.20") }
	if got := XfrmPeers(out, local); !slices.Equal(got, addrs("203.0.113.40")) {
		t.Fatal(got)
	}
}

func TestResolvConf(t *testing.T) {
	got := ResolvConf("# comment\nnameserver 127.0.0.53\noptions edns0\nnameserver 192.168.1.1\nnameserver 192.168.1.1\nsearch lan\n")
	if !slices.Equal(got, addrs("127.0.0.53", "192.168.1.1")) {
		t.Fatal(got)
	}
}

func TestProxies(t *testing.T) {
	server, pac := ScutilProxy("<dictionary> {\n  HTTPEnable : 1\n  HTTPPort : 8080\n  HTTPProxy : 127.0.0.1\n" +
		"  HTTPSEnable : 0\n  ProxyAutoConfigEnable : 1\n  ProxyAutoConfigURLString : http://wpad/x.pac\n}\n")
	if server != "http=127.0.0.1:8080" || pac != "http://wpad/x.pac" {
		t.Fatal(server, pac)
	}
	values := map[string]string{"org.gnome.system.proxy mode": "'manual'\n",
		"org.gnome.system.proxy.socks host": "'127.0.0.1'\n", "org.gnome.system.proxy.socks port": "1080\n",
		"org.gnome.system.proxy.https host": "''\n", "org.gnome.system.proxy.https port": "0\n"}
	server, _ = GnomeProxy(func(s, k string) string { return values[s+" "+k] })
	if server != "socks=127.0.0.1:1080" {
		t.Fatal(server)
	}
	if server, pac := GnomeProxy(func(string, string) string { return "'none'" }); server != "" || pac != "" {
		t.Fatal(server, pac)
	}
}

func TestResolvedDNS(t *testing.T) {
	ignore := netip.MustParseAddr("127.53.10.1")
	global, links := ResolvedDNS("Global: 127.53.10.1\nLink 2 (eth0): 192.168.1.1 fe80::1%2\nLink 3 (docker0):\n", ignore)
	if len(global) != 0 || !links {
		t.Fatal(global, links)
	}
	global, links = ResolvedDNS("Global: 9.9.9.9#dns.quad9.net\nLink 2 (eth0):\n", ignore)
	if !slices.Equal(global, addrs("9.9.9.9")) || links {
		t.Fatal(global, links)
	}
}

func TestConnected(t *testing.T) {
	proc := "  sl  local_address rem_address   st\n" +
		"   0: 0100007F:D2F0 010A357F:01BB 01 00000000:00000000\n" +
		"   1: 0100007F:D2F1 020A357F:0050 02 00000000:00000000\n" +
		"   2: 00000000:0050 00000000:0000 0A 00000000:00000000\n"
	if got := Connected(proc); !slices.Equal(got, addrs("127.53.10.1", "127.53.10.2")) {
		t.Fatal(got)
	}
}

func TestScutilVPN(t *testing.T) {
	list := ScutilConnected("Available network connection services in the current set (*=enabled):\n" +
		"* (Connected)      11111111-2222 PPP (L2TP)  \"Work VPN\" [PPP:L2TP]\n" +
		"* (Disconnected)   33333333-4444 VPN (x)     \"Other\" [VPN:x]\n")
	if !slices.Equal(list, []string{"Work VPN"}) {
		t.Fatal(list)
	}
	if got := ScutilRemote("<dictionary> {\n  UserDefined : <dictionary> {\n    RemoteAddress : vpn.example.net\n  }\n}\n"); got != "vpn.example.net" {
		t.Fatal(got)
	}
}

func TestSSFilters(t *testing.T) {
	keep := []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128"), netip.MustParsePrefix("fe80::/10")}
	if got := ExceptFilter(keep); got != "( not dst 127.0.0.0/8 and not dst [::1] and not dst [fe80::/10] )" {
		t.Fatal(got)
	}
	if got := ToFilter(addrs("203.0.113.5", "2001:db8::5")); got != "( dst 203.0.113.5 or dst [2001:db8::5] )" {
		t.Fatal(got)
	}
}

func TestLocation(t *testing.T) {
	for out, want := range map[string]string{"1\n": "on", "0\n": "off", "true\n": "on", "false\n": "off",
		"'true'": "on", "": "", "The domain/default pair does not exist\n": ""} {
		if got := Location(out); got != want {
			t.Errorf("Location(%q) = %q, want %q", out, got, want)
		}
	}
}
