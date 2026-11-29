// Package sites handles protected sites: domains that open only while protection
// is on. It holds the parts that do not depend on Windows.
package sites

import (
	"errors"
	"fmt"
	"net"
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

// Normalize turns what a user typed or pasted into a domain name.
func Normalize(s string) (string, error) {
	given := strings.TrimSpace(s)
	s = strings.ToLower(given)
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndex(s, "@"); i >= 0 {
		s = s[i+1:]
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	s = strings.TrimSuffix(strings.TrimPrefix(s, "*."), ".")
	s = strings.TrimPrefix(s, "www.")
	for _, r := range s {
		if r > 127 {
			return "", errors.New("write the domain with Latin letters (international names in their xn-- form)")
		}
	}
	bad := fmt.Errorf("%q is not a domain name like example.com", given)
	if _, err := netip.ParseAddr(s); err == nil {
		return "", errors.New("give a domain name, not an address (use an address range for addresses)")
	}
	labels := strings.Split(s, ".")
	if len(s) > 253 || len(labels) < 2 {
		return "", bad
	}
	for _, l := range labels {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return "", bad
		}
		for _, c := range l {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return "", bad
			}
		}
	}
	if strings.Trim(labels[len(labels)-1], "0123456789") == "" {
		return "", bad
	}
	return s, nil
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

// Needed returns the first of the hosts that protecting domain would block.
func Needed(domain string, hosts []string) (string, bool) {
	i := slices.IndexFunc(hosts, func(h string) bool { return under(strings.ToLower(h), domain) })
	if i < 0 {
		return "", false
	}
	return hosts[i], true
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
				if a, err := netip.ParseAddr(f[0]); err == nil && (ours(a) || f[0] == Nowhere || f[0] == "::") {
					continue
				}
			}
			inside = false
		}
		out = append(out, line)
	}
	return strings.Join(out, "")
}

// WithBlock is the hosts file with the i-th domain pointing to ip4(i) (and
// nowhere for IPv6). The lines come first, so that no other entry wins over them.
func WithBlock(content string, domains []string, ip4 func(i int) string) string {
	rest := WithoutBlock(content)
	if len(domains) == 0 {
		return rest
	}
	bom := ""
	if strings.HasPrefix(rest, "\ufeff") {
		bom, rest = "\ufeff", rest[len("\ufeff"):]
	}
	var b strings.Builder
	b.WriteString(bom + begin + "\r\n")
	for i, d := range domains {
		ip := ip4(i)
		for _, n := range Names(d) {
			fmt.Fprintf(&b, "%s %s\r\n:: %s\r\n", ip, n, n)
		}
	}
	b.WriteString(end + "\r\n")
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
