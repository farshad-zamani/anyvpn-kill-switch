// Package sites handles protected sites: domains that open only while protection
// is on. It holds the parts that do not depend on Windows.
package sites

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// Max is how many sites can be protected.
const Max = 100

// Sink is the address a blocked site resolves to. It is on this computer, and
// not 127.0.0.1, so that a web server of the user is not shadowed.
const Sink = "127.53.10.1"

// Nowhere is used while the program is not running: connections fail at once.
const Nowhere = "0.0.0.0"

// Style is how a system's hosts file is written.
type Style struct {
	EOL string // line end
	V6  string // where the names point for IPv6
}

// The styles. On Linux and macOS "::" and 0.0.0.0 lead to this computer, so IPv6
// points into the range reserved for discarding traffic.
var (
	WindowsHosts = Style{"\r\n", "::"}
	UnixHosts    = Style{"\n", "100::"}
)

// Where another program (a web server, say) holds the web ports on every address,
// nothing can listen on Sink. Each site then gets an address of its own, so that
// a connection to it still tells which site was asked for.
const perAddress = 200

// Address is the own address of the i-th site; the first is Sink.
func Address(i int) netip.Addr {
	return netip.AddrFrom4([4]byte{127, 53, byte(10 + i/perAddress), byte(1 + i%perAddress)})
}

// Index tells which site's own address ip is.
func Index(ip netip.Addr) (int, bool) {
	if !ours(ip) {
		return 0, false
	}
	b := ip.Unmap().As4()
	if b[2] < 10 || b[3] < 1 || int(b[3]) > perAddress {
		return 0, false
	}
	return int(b[2]-10)*perAddress + int(b[3]) - 1, true
}

// ours reports whether ip is in the block of loopback addresses used for sites.
func ours(ip netip.Addr) bool {
	return netip.PrefixFrom(netip.AddrFrom4([4]byte{127, 53, 0, 0}), 16).Contains(ip.Unmap())
}

// The hosts file knows no wildcards, so the usual names are listed.
var prefixes = []string{"", "www.", "m.", "app.", "api.", "web.", "mobile.", "login.", "account.", "accounts.",
	"auth.", "my.", "cdn.", "static."}

// Names are the names of domain written into the hosts file.
func Names(domain string) []string {
	var out []string
	for _, p := range prefixes {
		out = append(out, p+domain)
	}
	return out
}

// under reports whether host is domain or one of its subdomains.
func under(host, domain string) bool {
	return host == domain || strings.HasSuffix(host, "."+domain)
}

// Match returns the protected domain host belongs to.
func Match(host string, domains []string) (string, bool) {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, d := range domains {
		if under(host, d) {
			return d, true
		}
	}
	return "", false
}

const (
	begin = "# >>> AnyVPN Kill Switch: protected sites (managed by the program)"
	end   = "# <<< AnyVPN Kill Switch"
)

// WithoutBlock is the hosts file without the lines of this program.
func WithoutBlock(content string) string {
	var out []string
	inside := false
	for _, line := range strings.SplitAfter(content, "\n") {
		t := strings.TrimSpace(strings.TrimPrefix(line, "\ufeff"))
		switch {
		case t == begin:
			inside = true
			continue
		case t == end:
			inside = false
			continue
		case inside:
			// only lines this program writes: a damaged end mark must not cost
			// the user's own entries
			f := strings.Fields(t)
			if len(f) == 2 {
				if a, err := netip.ParseAddr(f[0]); err == nil && (ours(a) || f[0] == Nowhere || f[0] == WindowsHosts.V6 || f[0] == UnixHosts.V6) {
					continue
				}
			}
			inside = false
		}
		out = append(out, line)
	}
	return strings.Join(out, "")
}

// WithBlock is the Windows hosts file with the i-th domain pointing to ip4(i) (and
// nowhere for IPv6). The lines come first, so that no other entry wins over them.
func WithBlock(content string, domains []string, ip4 func(i int) string) string {
	return WindowsHosts.With(content, domains, ip4)
}

// With is WithBlock for a hosts file of this style.
func (st Style) With(content string, domains []string, ip4 func(i int) string) string {
	rest := WithoutBlock(content)
	if len(domains) == 0 {
		return rest
	}
	bom := ""
	if strings.HasPrefix(rest, "\ufeff") {
		bom, rest = "\ufeff", rest[len("\ufeff"):]
	}
	var b strings.Builder
	b.WriteString(bom + begin + st.EOL)
	for i, d := range domains {
		ip := ip4(i)
		for _, n := range Names(d) {
			fmt.Fprintf(&b, "%s %s%s%s %s%s", ip, n, st.EOL, st.V6, n, st.EOL)
		}
	}
	b.WriteString(end + st.EOL)
	b.WriteString(rest)
	return b.String()
}

// WithBypass adds the domains to a Windows proxy exception list, so that a
// browser behind a system proxy resolves them itself. It returns the new list and
// the entries it added.
func WithBypass(list string, domains []string) (string, []string) {
	have := map[string]bool{}
	parts := strings.FieldsFunc(list, func(r rune) bool { return r == ';' })
	for _, p := range parts {
		have[strings.ToLower(strings.TrimSpace(p))] = true
	}
	var added []string
	for _, d := range domains {
		for _, e := range []string{d, "*." + d} {
			if !have[e] {
				have[e] = true
				added = append(added, e)
			}
		}
	}
	return strings.Join(append(slices.Clone(added), parts...), ";"), added
}

// WithoutBypass removes the entries from a proxy exception list.
func WithoutBypass(list string, entries []string) string {
	var out []string
	for _, p := range strings.FieldsFunc(list, func(r rune) bool { return r == ';' }) {
		if !slices.Contains(entries, strings.ToLower(strings.TrimSpace(p))) {
			out = append(out, p)
		}
	}
	return strings.Join(out, ";")
}

// pinMark ends every line that holds the address of a VPN server.
const pinMark = "# anyvpn-vpn-server"

// WithPins is the hosts file with the addresses of VPN servers that are given by
// name, so that the VPN can find them while name lookups are closed. Without any
// it takes the earlier lines out.
func (st Style) WithPins(content string, pins map[string][]netip.Addr) string {
	var rest []string
	for _, line := range strings.SplitAfter(content, "\n") {
		if !strings.HasSuffix(strings.TrimSpace(line), pinMark) {
			rest = append(rest, line)
		}
	}
	var names []string
	for n := range pins {
		names = append(names, n)
	}
	slices.Sort(names)
	var b strings.Builder
	for _, n := range names {
		for _, a := range pins[n] {
			fmt.Fprintf(&b, "%s %s %s%s", a, n, pinMark, st.EOL)
		}
	}
	return b.String() + strings.Join(rest, "")
}
