package sites

// Blocking names is not enough on its own: a browser keeps the connections it
// already has to a site (also over QUIC) and remembers its addresses for a
// while. So the addresses of protected sites are collected and blocked as well
// while the sites are blocked.

import (
	"net/netip"
	"slices"
	"time"
)

const (
	// Settle is how long after blocking every known address stays blocked: by
	// then the connections a browser had are gone and its memory has expired.
	Settle = 10 * time.Minute
	// QuicPause is how long browsers lose UDP port 443 after blocking, which ends
	// QUIC connections to addresses not known to us; they fall back to TCP.
	QuicPause = 2 * time.Minute

	maxSeen   = 300
	forgetAge = 12 * time.Hour
)

// Names whose addresses are worth collecting.
var collected = []string{"", "www.", "m.", "mail.", "accounts.", "api.", "app.", "web."}

// AddressNames are the names of domain whose addresses are collected.
func AddressNames(domain string) []string {
	var out []string
	for _, p := range collected {
		out = append(out, p+domain)
	}
	return out
}

// Large shared networks serve thousands of unrelated sites from one address.
// Their addresses are blocked only while a block settles.
var shared = []uint32{13335, 209242, 20940, 16625, 54113, 16509, 14618, 8075, 396982, 15133, 22822, 19551, 30148, 200325}

// SharedNetwork reports whether the network operator hosts many unrelated sites.
func SharedNetwork(asn uint32) bool { return slices.Contains(shared, asn) }

// Seen holds addresses of protected sites with when each was last seen (Unix
// seconds), keyed by the address.
type Seen map[string]int64

// Add records the public addresses among ips.
func (s Seen) Add(ips []netip.Addr, now time.Time) {
	for _, a := range ips {
		a = a.Unmap()
		if a.IsValid() && a.IsGlobalUnicast() && !a.IsPrivate() && !a.IsLoopback() {
			s[a.String()] = now.Unix()
		}
	}
}

// Addresses lists everything recorded.
func (s Seen) Addresses() []netip.Addr {
	var out []netip.Addr
	for k := range s {
		if a, err := netip.ParseAddr(k); err == nil {
			out = append(out, a)
		}
	}
	slices.SortFunc(out, netip.Addr.Compare)
	return out
}

// Trim forgets old entries and keeps the list small enough to store.
func (s Seen) Trim(now time.Time) {
	var keys []string
	for k, at := range s {
		if now.Unix()-at > int64(forgetAge/time.Second) {
			delete(s, k)
			continue
		}
		keys = append(keys, k)
	}
	if len(keys) <= maxSeen {
		return
	}
	slices.SortFunc(keys, func(a, b string) int { return int(s[b] - s[a]) })
	for _, k := range keys[maxSeen:] {
		delete(s, k)
	}
}

// Cut returns the addresses to block now. since is the time the sites have been
// blocked. namesWork is false when the name block was seen not to take effect:
// then every address stays blocked.
func (s Seen) Cut(since time.Duration, namesWork bool, asn func(netip.Addr) uint32) []netip.Addr {
	var out []netip.Addr
	for k := range s {
		a, err := netip.ParseAddr(k)
		if err != nil {
			continue
		}
		if since >= Settle && namesWork && SharedNetwork(asn(a)) {
			continue
		}
		out = append(out, a)
	}
	slices.SortFunc(out, netip.Addr.Compare)
	return out
}
