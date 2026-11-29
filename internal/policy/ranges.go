package policy

import (
	"errors"
	"fmt"
	"math/bits"
	"net/netip"
	"slices"
)

// RangeSize says how wide a range built from listed addresses should be.
type RangeSize int

const (
	RangeBlock RangeSize = iota // /24 around each address (IPv6: /64)
	RangeWide                   // /16 around each address (IPv6: /48)
	RangeCover                  // the smallest single block that covers all of them
)

// A range built from far apart addresses would quietly allow millions of
// strangers' addresses, so the covering range may not be wider than this.
const (
	coverLimit4 = 16
	coverLimit6 = 32
)

// BuildRanges turns addresses or ranges picked from a list into ranges.
func BuildRanges(selected []netip.Prefix, size RangeSize) ([]netip.Prefix, error) {
	if len(selected) == 0 {
		return nil, errors.New("select one or more addresses first")
	}
	var in []netip.Prefix
	for _, p := range selected {
		if !p.IsValid() {
			return nil, errors.New("not an address")
		}
		in = append(in, p.Masked())
	}
	if size == RangeCover {
		p, err := cover(in)
		if err != nil {
			return nil, err
		}
		return []netip.Prefix{p}, nil
	}
	var out []netip.Prefix
	for _, p := range in {
		want := 24
		switch {
		case p.Addr().Is4() && size == RangeWide:
			want = 16
		case p.Addr().Is6() && size == RangeWide:
			want = 48
		case p.Addr().Is6():
			want = 64
		}
		q, err := p.Addr().Prefix(min(want, p.Bits()))
		if err != nil {
			return nil, err
		}
		out = append(out, q)
	}
	slices.SortFunc(out, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	// drop duplicates and ranges that another one already contains
	var kept []netip.Prefix
	for _, p := range out {
		if !slices.ContainsFunc(kept, func(k netip.Prefix) bool { return k.Bits() <= p.Bits() && k.Contains(p.Addr()) }) {
			kept = append(kept, p)
		}
	}
	return kept, nil
}

// common is the number of leading bits two addresses of one family share.
func common(a, b netip.Addr) int {
	x, y := a.AsSlice(), b.AsSlice()
	for i := range x {
		if d := x[i] ^ y[i]; d != 0 {
			return i*8 + bits.LeadingZeros8(d)
		}
	}
	return len(x) * 8
}

func cover(in []netip.Prefix) (netip.Prefix, error) {
	first := in[0]
	width := first.Bits()
	for _, p := range in[1:] {
		if p.Addr().Is4() != first.Addr().Is4() {
			return netip.Prefix{}, errors.New("one range cannot cover both IPv4 and IPv6 addresses")
		}
		width = min(width, p.Bits(), common(first.Addr(), p.Addr()))
	}
	limit := coverLimit4
	if first.Addr().Is6() {
		limit = coverLimit6
	}
	if width < limit && len(in) > 1 {
		return netip.Prefix{}, fmt.Errorf("these addresses are too far apart for one range; choose a block size instead")
	}
	return first.Addr().Prefix(width)
}

// SizeText says how many addresses the ranges hold.
func SizeText(ranges []netip.Prefix) string {
	var n uint64
	for _, p := range ranges {
		host := p.Addr().BitLen() - p.Bits()
		if p.Addr().Is6() {
			if host > 0 {
				return "a large IPv6 block"
			}
			n++
			continue
		}
		n += 1 << host
	}
	if n == 1 {
		return "1 address"
	}
	digits := fmt.Sprint(n)
	for i := len(digits) - 3; i > 0; i -= 3 {
		digits = digits[:i] + "," + digits[i:]
	}
	return digits + " addresses"
}
