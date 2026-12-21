// Package unixnet reads what the network tools of Linux and macOS print. It runs
// nothing itself, so that it can be tested on any system.
package unixnet

import (
	"bufio"
	"encoding/json"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// Public resolvers some VPN tools route around the tunnel. A host route to one
// of them does not make it a VPN server.
var resolvers = []string{"1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112",
	"2606:4700:4700::1111", "2606:4700:4700::1001", "2001:4860:4860::8888", "2001:4860:4860::8844", "2620:fe::fe"}

// server reports whether a could be the server of a VPN.
func server(a netip.Addr) bool {
	return a.IsValid() && a.IsGlobalUnicast() && !a.IsLoopback() && !a.IsLinkLocalUnicast() && !a.IsMulticast()
}

func address(s string) (netip.Addr, bool) {
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	a, err := netip.ParseAddr(strings.Trim(s, "[]"))
	return a.Unmap().WithZone(""), err == nil
}

func add(list []netip.Addr, a netip.Addr) []netip.Addr {
	if server(a) && !slices.Contains(list, a) {
		list = append(list, a)
	}
	return list
}

// Endpoints are the peers in the output of "wg show all endpoints".
func Endpoints(out string) []netip.Addr {
	var list []netip.Addr
	for line := range strings.Lines(out) {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if a, ok := address(f[len(f)-1]); ok {
			list = add(list, a)
		}
	}
	return list
}

// Marks are the firewall marks in the output of "wg show all fwmark".
func Marks(out string) []uint32 {
	var list []uint32
	for line := range strings.Lines(out) {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		n, err := strconv.ParseUint(f[len(f)-1], 0, 32)
		if err == nil && n != 0 && !slices.Contains(list, uint32(n)) {
			list = append(list, uint32(n))
		}
	}
	return list
}

// Route is one routing table entry.
type Route struct {
	Destination string
	Gateway     string
	Device      string
	Table       string
	Flags       string // macOS only
}

// Linux reads the output of "ip -j route show table all".
func Linux(out []byte) []Route {
	var raw []struct {
		Dst     string `json:"dst"`
		Gateway string `json:"gateway"`
		Dev     string `json:"dev"`
		Table   string `json:"table"`
		Type    string `json:"type"`
	}
	if json.Unmarshal(out, &raw) != nil {
		return nil
	}
	var list []Route
	for _, r := range raw {
		if r.Type != "" && r.Type != "unicast" {
			continue // local, broadcast, blackhole …
		}
		list = append(list, Route{Destination: r.Dst, Gateway: r.Gateway, Device: r.Dev, Table: r.Table})
	}
	return list
}

// Mac reads the output of "netstat -rn".
func Mac(out string) []Route {
	var list []Route
	for line := range strings.Lines(out) {
		f := strings.Fields(line)
		if len(f) < 4 || f[0] == "Destination" {
			continue
		}
		list = append(list, Route{Destination: f[0], Gateway: f[1], Flags: f[2], Device: f[3]})
	}
	return list
}

// HostRoutes are the single addresses reached through a gateway on an interface
// that is not a tunnel. VPN programs add such a route to their server, so that
// the tunnel does not carry its own traffic.
func HostRoutes(routes []Route, tunnel func(string) bool, exclude []netip.Addr) []netip.Addr {
	var list []netip.Addr
	for _, r := range routes {
		if r.Gateway == "" || tunnel(r.Device) || (r.Table != "" && r.Table != "main" && r.Table != "254") {
			continue
		}
		if r.Flags != "" { // macOS: a static host route through a gateway
			if !strings.Contains(r.Flags, "G") || !strings.Contains(r.Flags, "H") || !strings.Contains(r.Flags, "S") ||
				strings.Contains(r.Flags, "W") {
				continue
			}
		}
		dst := strings.TrimSuffix(strings.TrimSuffix(r.Destination, "/32"), "/128")
		a, err := netip.ParseAddr(dst)
		if err != nil || slices.Contains(exclude, a) || slices.Contains(resolvers, a.String()) {
			continue
		}
		if g, ok := address(r.Gateway); ok && g == a {
			continue // the gateway itself
		}
		list = add(list, a.Unmap())
	}
	return list
}

// maxBypass bounds the networks written into one firewall rule.
const maxBypass = 4096

// Bypass are the networks the routing table sends around the VPN tunnel: static
// routes through a gateway on an interface that is not a tunnel. A VPN that keeps
// one country, or a company network, outside the tunnel adds them. Single
// addresses are left out (they are VPN servers, see HostRoutes), and so is the
// local network, which has no gateway. Anything shorter than /8 (IPv4) or /16
// (IPv6) is a route of the tunnel itself, not an exception to it.
func Bypass(routes []Route, tunnel func(string) bool) []netip.Prefix {
	var list []netip.Prefix
	for _, r := range routes {
		if r.Gateway == "" || tunnel(r.Device) || (r.Table != "" && r.Table != "main" && r.Table != "254") {
			continue
		}
		if r.Flags != "" { // macOS: a static route through a gateway, not a host, cloned or scoped one
			if !strings.Contains(r.Flags, "G") || !strings.Contains(r.Flags, "S") || strings.ContainsAny(r.Flags, "HIWLBRbm") {
				continue
			}
		}
		if _, ok := address(r.Gateway); !ok {
			continue // "link#4" and hardware addresses are no gateways
		}
		p, ok := destination(r.Destination)
		if !ok || p.IsSingleIP() || !p.Addr().IsGlobalUnicast() || p.Bits() < shortest(p.Addr()) {
			continue
		}
		list = append(list, p)
	}
	slices.SortFunc(list, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	// A network inside another one adds nothing, and a firewall refuses sets
	// whose entries overlap. The list is in order, so only the last one kept can
	// contain the next.
	kept := list[:0]
	for _, p := range list {
		if len(kept) > 0 && kept[len(kept)-1].Contains(p.Addr()) && kept[len(kept)-1].Bits() <= p.Bits() {
			continue
		}
		kept = append(kept, p)
	}
	if len(kept) > maxBypass {
		kept = kept[:maxBypass]
	}
	return kept
}

// shortest is the shortest network Bypass accepts.
func shortest(a netip.Addr) int {
	if a.Is4() {
		return 8
	}
	return 16
}

// destination reads the destination of a route. macOS writes an IPv4 network
// without its trailing zero parts: "5.160/16", and "192.168" for a class C
// network, whose length it leaves out when it is the natural one.
func destination(s string) (netip.Prefix, bool) {
	addr, length, hasLength := strings.Cut(s, "/")
	addr, _, _ = strings.Cut(addr, "%") // the zone of a link-local address
	bits := -1
	if hasLength {
		n, err := strconv.Atoi(length)
		if err != nil {
			return netip.Prefix{}, false
		}
		bits = n
	}
	if strings.Contains(addr, ":") {
		a, err := netip.ParseAddr(addr)
		if err != nil {
			return netip.Prefix{}, false
		}
		if bits < 0 {
			bits = 128
		}
		p, err := a.Prefix(bits)
		return p, err == nil
	}
	parts := strings.Split(addr, ".")
	written := len(parts)
	if written > 4 {
		return netip.Prefix{}, false
	}
	for len(parts) < 4 {
		parts = append(parts, "0")
	}
	a, err := netip.ParseAddr(strings.Join(parts, "."))
	if err != nil {
		return netip.Prefix{}, false
	}
	if bits < 0 {
		first := a.As4()[0]
		switch {
		case written == 4:
			bits = 32
		case first < 128:
			bits = 8
		case first < 192:
			bits = 16
		case first < 224:
			bits = 24
		default:
			return netip.Prefix{}, false
		}
		if written < 4 {
			if m, _ := a.Prefix(bits); m.Addr() != a {
				return netip.Prefix{}, false // not what its natural length would write
			}
		}
	}
	p, err := a.Prefix(bits)
	return p, err == nil
}

// XfrmPeers are the other ends of the IPsec associations in "ip xfrm state".
// local reports whether an address belongs to this computer.
func XfrmPeers(out string, local func(netip.Addr) bool) []netip.Addr {
	var list []netip.Addr
	for line := range strings.Lines(out) {
		f := strings.Fields(line)
		if len(f) < 4 || f[0] != "src" || f[2] != "dst" {
			continue
		}
		for _, s := range []string{f[1], f[3]} {
			if a, ok := address(s); ok && !local(a) {
				list = add(list, a)
			}
		}
	}
	return list
}

// ResolvConf lists the name servers of a resolv.conf file.
func ResolvConf(text string) []netip.Addr {
	var list []netip.Addr
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 2 || f[0] != "nameserver" {
			continue
		}
		if a, err := netip.ParseAddr(f[1]); err == nil && !slices.Contains(list, a.Unmap()) {
			list = append(list, a.Unmap())
		}
	}
	return list
}

// ScutilProxy reads "scutil --proxy" of macOS into the form of the Windows proxy
// setting ("https=host:port"), and the address of a proxy script.
func ScutilProxy(out string) (server, pac string) {
	v := map[string]string{}
	for line := range strings.Lines(out) {
		k, value, ok := strings.Cut(line, " : ")
		if ok {
			v[strings.TrimSpace(k)] = strings.TrimSpace(value)
		}
	}
	pick := func(kind string) string {
		if v[kind+"Enable"] != "1" || v[kind+"Proxy"] == "" || v[kind+"Port"] == "" {
			return ""
		}
		return net.JoinHostPort(v[kind+"Proxy"], v[kind+"Port"])
	}
	for _, k := range []struct{ scutil, name string }{{"HTTPS", "https"}, {"HTTP", "http"}, {"SOCKS", "socks"}} {
		if s := pick(k.scutil); s != "" {
			server = k.name + "=" + s
			break
		}
	}
	if v["ProxyAutoConfigEnable"] == "1" {
		pac = v["ProxyAutoConfigURLString"]
	}
	return server, pac
}

// GnomeProxy turns the output of gsettings (quoted strings and numbers) into the
// form of the Windows proxy setting. get returns the value of "schema key".
func GnomeProxy(get func(schema, key string) string) (server, pac string) {
	text := func(schema, key string) string { return strings.Trim(strings.TrimSpace(get(schema, key)), "'\"") }
	switch text("org.gnome.system.proxy", "mode") {
	case "auto":
		return "", text("org.gnome.system.proxy", "autoconfig-url")
	case "manual":
	default:
		return "", ""
	}
	for _, kind := range []string{"https", "http", "socks"} {
		host := text("org.gnome.system.proxy."+kind, "host")
		port := text("org.gnome.system.proxy."+kind, "port")
		if host != "" && port != "" && port != "0" {
			return kind + "=" + net.JoinHostPort(host, port), ""
		}
	}
	return "", ""
}

// ResolvedDNS reads "resolvectl dns": the servers set for the whole system and
// whether any network interface has servers of its own. ignore is left out.
func ResolvedDNS(out string, ignore netip.Addr) (global []netip.Addr, links bool) {
	for line := range strings.Lines(out) {
		name, rest, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok {
			continue
		}
		var list []netip.Addr
		for _, f := range strings.Fields(rest) {
			f, _, _ = strings.Cut(f, "#") // address#name for DNS over TLS
			if a, ok := address(f); ok && a != ignore {
				list = append(list, a)
			}
		}
		switch {
		case name == "Global":
			global = append(global, list...)
		case strings.HasPrefix(name, "Link ") && len(list) > 0:
			links = true
		}
	}
	return global, links
}

// Connected are the remote addresses of the TCP connections in /proc/net/tcp
// that are being made or are open.
func Connected(proc string) []netip.Addr {
	var list []netip.Addr
	for line := range strings.Lines(proc) {
		f := strings.Fields(line)
		if len(f) < 4 || (f[3] != "01" && f[3] != "02" && f[3] != "03") {
			continue
		}
		host, _, ok := strings.Cut(f[2], ":")
		if !ok || len(host) != 8 {
			continue
		}
		n, err := strconv.ParseUint(host, 16, 32)
		if err != nil {
			continue
		}
		// the kernel writes the address as a number of this computer
		a := netip.AddrFrom4([4]byte{byte(n), byte(n >> 8), byte(n >> 16), byte(n >> 24)})
		if !slices.Contains(list, a) {
			list = append(list, a)
		}
	}
	return list
}

// ScutilConnected are the names of the connected VPN services in "scutil --nc
// list" of macOS.
func ScutilConnected(out string) []string {
	var list []string
	for line := range strings.Lines(out) {
		if !strings.Contains(line, "(Connected)") {
			continue
		}
		if _, rest, ok := strings.Cut(line, `"`); ok {
			if name, _, ok := strings.Cut(rest, `"`); ok && name != "" {
				list = append(list, name)
			}
		}
	}
	return list
}

// ScutilRemote is the server of a VPN service in "scutil --nc show <name>": an
// address or a name, or "".
func ScutilRemote(out string) string {
	for line := range strings.Lines(out) {
		k, v, ok := strings.Cut(line, " : ")
		if ok && strings.TrimSpace(k) == "RemoteAddress" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// The filters of "ss". IPv6 addresses, with their length if any, go in brackets.
func ssDestination(p netip.Prefix) string {
	s := p.String()
	if p.IsSingleIP() {
		s = p.Addr().String()
	}
	if p.Addr().Is6() {
		s = "[" + s + "]"
	}
	return "dst " + s
}

// ExceptFilter matches the connections to anywhere but the given destinations.
func ExceptFilter(keep []netip.Prefix) string {
	var parts []string
	for _, p := range keep {
		parts = append(parts, "not "+ssDestination(p))
	}
	return "( " + strings.Join(parts, " and ") + " )"
}

// ToFilter matches the connections to any of the addresses.
func ToFilter(ips []netip.Addr) string {
	var parts []string
	for _, a := range ips {
		parts = append(parts, ssDestination(netip.PrefixFrom(a, a.BitLen())))
	}
	return "( " + strings.Join(parts, " or ") + " )"
}

// Location reads the answer of a system tool about the location services:
// "1" or "true" is "on", "0" or "false" is "off", anything else "" (not known).
func Location(out string) string {
	switch strings.Trim(strings.TrimSpace(out), "'\"") {
	case "1", "true":
		return "on"
	case "0", "false":
		return "off"
	}
	return ""
}
