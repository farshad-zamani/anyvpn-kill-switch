package policy

import (
	"net/netip"
	"slices"
	"testing"
)

func prefixes(s ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, x := range s {
		if a, err := netip.ParseAddr(x); err == nil {
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
			continue
		}
		out = append(out, netip.MustParsePrefix(x))
	}
	return out
}

func TestBuildRanges(t *testing.T) {
	cases := []struct {
		name string
		in   []string
		size RangeSize
		want []string
	}{
		{"block around one", []string{"149.102.237.56"}, RangeBlock, []string{"149.102.237.0/24"}},
		{"wide around one", []string{"149.102.237.56"}, RangeWide, []string{"149.102.0.0/16"}},
		{"same block once", []string{"203.0.113.24", "203.0.113.61"}, RangeBlock, []string{"203.0.113.0/24"}},
		{"two blocks", []string{"198.51.100.7", "203.0.113.61"}, RangeBlock, []string{"198.51.100.0/24", "203.0.113.0/24"}},
		{"a wider entry stays", []string{"10.1.0.0/16", "10.1.2.3"}, RangeBlock, []string{"10.1.0.0/16"}},
		{"cover neighbours", []string{"203.0.113.24", "203.0.113.61"}, RangeCover, []string{"203.0.113.0/26"}},
		{"cover across blocks", []string{"203.0.112.9", "203.0.115.1"}, RangeCover, []string{"203.0.112.0/22"}},
		{"cover one", []string{"203.0.113.24"}, RangeCover, []string{"203.0.113.24/32"}},
		{"cover includes whole ranges", []string{"203.0.113.0/24", "203.0.112.1"}, RangeCover, []string{"203.0.112.0/23"}},
		{"ipv6 block", []string{"2a02:6ea0:d527:1e3:341e:f2fc:874d:22a8"}, RangeBlock, []string{"2a02:6ea0:d527:1e3::/64"}},
		{"ipv6 wide", []string{"2a02:6ea0:d527:1e3::1", "2a02:6ea0:d527:157::1"}, RangeWide, []string{"2a02:6ea0:d527::/48"}},
	}
	for _, c := range cases {
		got, err := BuildRanges(prefixes(c.in...), c.size)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if !slices.Equal(got, prefixes(c.want...)) {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

func TestBuildRangesRefuses(t *testing.T) {
	for name, in := range map[string][]string{
		"nothing":      {},
		"far apart":    {"149.102.237.56", "163.123.193.23"},
		"mixed":        {"203.0.113.1", "2001:db8::1"},
		"far apart v6": {"2a02:6ea0::1", "2606:4700::1"},
	} {
		if got, err := BuildRanges(prefixes(in...), RangeCover); err == nil {
			t.Errorf("%s: got %v", name, got)
		}
	}
}

func TestSizeText(t *testing.T) {
	for want, in := range map[string][]string{
		"1 address":          {"203.0.113.1"},
		"256 addresses":      {"203.0.113.0/24"},
		"65,536 addresses":   {"203.0.0.0/16"},
		"512 addresses":      {"203.0.113.0/24", "198.51.100.0/24"},
		"a large IPv6 block": {"2001:db8::/64"},
	} {
		if got := SizeText(prefixes(in...)); got != want {
			t.Errorf("%v: got %q, want %q", in, got, want)
		}
	}
}

func TestSavedApprovalRoundTrip(t *testing.T) {
	r := Rules{Follow: FollowNetwork, PrefixBits: 32}
	ip := netip.MustParseAddr("203.0.113.9")
	a := NewApproval()
	a.Add(r, ip, Location{Country: "DE", ASN: 64500})
	b := Import(a.Export())
	if !b.Has(r, ip) || !b.Allows(r, netip.MustParseAddr("198.51.100.1"), Location{Country: "DE", ASN: 64500}) {
		t.Fatalf("lost: %+v", b.Export())
	}
}
