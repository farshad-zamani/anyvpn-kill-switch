// Package policy decides whether a public address may be used.
package policy

import (
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
)

// Channel is one way traffic can leave the computer.
type Channel string

const (
	IPv4  Channel = "ipv4"
	IPv6  Channel = "ipv6"
	UDP   Channel = "udp"   // public address seen by UDP traffic (STUN)
	Proxy Channel = "proxy" // public address seen through the Windows system proxy
)

// Channels lists every channel in display order.
var Channels = []Channel{IPv4, IPv6, UDP, Proxy}

// Candidate is a set of observed addresses, one set per channel.
type Candidate map[Channel][]netip.Addr

// Location is what is known about a public address.
type Location struct {
	Country string // from the built-in database
	Live    string // reported by the probe service itself, if it reports one
	ASN     uint32
	Org     string
}

// Effective is the best known country code, or "" if unknown.
func (l Location) Effective() string {
	if l.Live != "" {
		return l.Live
	}
	return l.Country
}

func (l Location) String() string {
	cc := l.Effective()
	if cc == "" {
		cc = "??"
	}
	if l.Live != "" && l.Country != "" && l.Live != l.Country {
		cc = l.Live + "/" + l.Country
	}
	if l.ASN == 0 {
		return cc
	}
	return strings.TrimSpace(fmt.Sprintf("%s, AS%d %s", cc, l.ASN, l.Org))
}

// Follow tells which addresses count as "the same place" as an approved one.
type Follow string

const (
	FollowIP      Follow = "ip"      // the same address (or ipv4_prefix block)
	FollowCountry Follow = "country" // any address in the same country
	FollowNetwork Follow = "network" // same country and same network operator (ASN)
)

// Rules are the user's standing decisions about addresses.
type Rules struct {
	Follow         Follow
	PrefixBits     int // IPv4 comparison width
	TrustRanges    []netip.Prefix
	BlockRanges    []netip.Prefix
	BlockCountries []string // upper case two letter codes
	AllowCountries []string // always accepted, like TrustRanges
}

// Key is the block of addresses that approving ip approves.
func (r Rules) Key(ip netip.Addr) netip.Prefix {
	ip = ip.Unmap()
	bits := r.PrefixBits
	if bits <= 0 || bits > 32 {
		bits = 32
	}
	if ip.Is6() {
		bits = 64 // IPv6 temporary addresses rotate inside the same /64
	}
	p, _ := ip.Prefix(bits)
	return p
}

func contains(list []netip.Prefix, ip netip.Addr) (netip.Prefix, bool) {
	for _, p := range list {
		if p.Contains(ip) {
			return p, true
		}
	}
	return netip.Prefix{}, false
}

// Forbidden reports whether the address may never be used, and why.
// A forbidden address cannot be approved and is not rescued by a trusted range.
func (r Rules) Forbidden(ip netip.Addr, loc Location) (string, bool) {
	ip = ip.Unmap()
	if p, ok := contains(r.BlockRanges, ip); ok {
		return fmt.Sprintf("%s is inside the blocked range %s", ip, p), true
	}
	// Either source naming a blocked country is enough.
	for _, cc := range []string{loc.Live, loc.Country} {
		if cc != "" && slices.Contains(r.BlockCountries, cc) {
			return fmt.Sprintf("%s is in the blocked country %s", ip, cc), true
		}
	}
	return "", false
}

// CountryAllowed reports whether the address is in an always allowed country.
func (r Rules) CountryAllowed(loc Location) bool {
	cc := loc.Effective()
	return cc != "" && slices.Contains(r.AllowCountries, cc)
}

// Approval remembers what the user accepted on one channel.
type Approval struct {
	prefixes  map[netip.Prefix]bool
	countries map[string]bool
	asns      map[uint32]bool
}

// NewApproval returns an empty approval.
func NewApproval() *Approval {
	return &Approval{map[netip.Prefix]bool{}, map[string]bool{}, map[uint32]bool{}}
}

// Add approves an address and records where it is.
func (a *Approval) Add(r Rules, ip netip.Addr, loc Location) {
	a.prefixes[r.Key(ip)] = true
	if cc := loc.Effective(); cc != "" {
		a.countries[cc] = true
	}
	if loc.ASN != 0 {
		a.asns[loc.ASN] = true
	}
}

// Has reports whether this very address (or its block) was approved.
func (a *Approval) Has(r Rules, ip netip.Addr) bool {
	return a != nil && a.prefixes[r.Key(ip)]
}

// Remove takes back the approval of an address. With the last address gone, its
// country and provider are no longer accepted either.
func (a *Approval) Remove(r Rules, ip netip.Addr) {
	if a == nil || !a.prefixes[r.Key(ip)] {
		return
	}
	delete(a.prefixes, r.Key(ip))
	a.trim()
}

// trim drops what an approval without any address would still accept.
func (a *Approval) trim() {
	if len(a.prefixes) == 0 {
		clear(a.countries)
		clear(a.asns)
	}
}

// Allows reports whether ip is acceptable. It does not look at Forbidden;
// callers must check that first. A nil approval allows only what the standing
// rules allow: trusted ranges and always allowed countries.
func (a *Approval) Allows(r Rules, ip netip.Addr, loc Location) bool {
	ip = ip.Unmap()
	if _, ok := contains(r.TrustRanges, ip); ok {
		return true
	}
	if r.CountryAllowed(loc) {
		return true
	}
	if a == nil {
		return false
	}
	if a.prefixes[r.Key(ip)] {
		return true
	}
	cc := loc.Effective()
	switch r.Follow {
	case FollowCountry:
		return cc != "" && a.countries[cc]
	case FollowNetwork:
		return cc != "" && a.countries[cc] && loc.ASN != 0 && a.asns[loc.ASN]
	}
	return false
}

// Describe lists what is approved, for the status screen.
func (a *Approval) Describe(r Rules) string {
	if a == nil {
		return ""
	}
	var addrs []string
	for p := range a.prefixes {
		if p.IsSingleIP() {
			addrs = append(addrs, p.Addr().String())
		} else {
			addrs = append(addrs, p.String())
		}
	}
	sort.Strings(addrs)
	out := strings.Join(addrs, ", ")
	if r.Follow == FollowCountry || r.Follow == FollowNetwork {
		var cc []string
		for c := range a.countries {
			cc = append(cc, c)
		}
		sort.Strings(cc)
		out += " + any address in " + strings.Join(cc, "/")
		if r.Follow == FollowNetwork {
			var as []string
			for n := range a.asns {
				as = append(as, fmt.Sprintf("AS%d", n))
			}
			sort.Strings(as)
			out += " from " + strings.Join(as, "/")
		}
	}
	return out
}

// Saved is an Approval in a form that can be stored.
type Saved struct {
	Prefixes  []netip.Prefix `json:"prefixes,omitempty"`
	Countries []string       `json:"countries,omitempty"`
	ASNs      []uint32       `json:"asns,omitempty"`
}

// Export returns the approval in a stable order.
func (a *Approval) Export() Saved {
	var s Saved
	if a == nil {
		return s
	}
	for p := range a.prefixes {
		s.Prefixes = append(s.Prefixes, p)
	}
	slices.SortFunc(s.Prefixes, func(x, y netip.Prefix) int {
		if c := x.Addr().Compare(y.Addr()); c != 0 {
			return c
		}
		return x.Bits() - y.Bits()
	})
	for c := range a.countries {
		s.Countries = append(s.Countries, c)
	}
	slices.Sort(s.Countries)
	for n := range a.asns {
		s.ASNs = append(s.ASNs, n)
	}
	slices.Sort(s.ASNs)
	return s
}

// Import rebuilds an approval.
func Import(s Saved) *Approval {
	a := NewApproval()
	for _, p := range s.Prefixes {
		if p.IsValid() {
			a.prefixes[p] = true
		}
	}
	for _, c := range s.Countries {
		a.countries[c] = true
	}
	for _, n := range s.ASNs {
		a.asns[n] = true
	}
	a.trim() // versions before 1.4.0 kept them after the address was removed
	return a
}
