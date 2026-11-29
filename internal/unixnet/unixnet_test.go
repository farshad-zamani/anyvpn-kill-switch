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
