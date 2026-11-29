package sites

import (
	"fmt"
	"net/netip"
	"slices"
	"testing"
	"time"
)

func addrs(s ...string) []netip.Addr {
	var out []netip.Addr
	for _, x := range s {
		out = append(out, netip.MustParseAddr(x))
	}
	return out
}

func TestSeenAddresses(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	s := Seen{}
	s.Add(addrs("142.251.157.119", "2001:4860:482d:7700::", "::ffff:142.251.157.119",
		"127.53.10.1", "0.0.0.0", "::", "192.168.1.1", "104.16.1.1"), now)
	if len(s) != 3 {
		t.Fatal("only public addresses are kept, once each:", s)
	}
	asn := func(a netip.Addr) uint32 {
		if a == netip.MustParseAddr("104.16.1.1") {
			return 13335 // a large shared network
		}
		return 15169
	}
	all := addrs("104.16.1.1", "142.251.157.119", "2001:4860:482d:7700::")
	if got := s.Cut(time.Minute, true, asn); !slices.Equal(got, all) {
		t.Fatal("while settling everything is blocked:", got)
	}
	if got := s.Cut(Settle, true, asn); !slices.Equal(got, all[1:]) {
		t.Fatal("later the shared address is released:", got)
	}
	if got := s.Cut(time.Hour, false, asn); !slices.Equal(got, all) {
		t.Fatal("unless blocking by name does not work:", got)
	}

	s.Trim(now.Add(forgetAge + time.Minute))
	if len(s) != 0 {
		t.Fatal("old entries stay:", s)
	}
	for i := range maxSeen + 20 {
		s.Add(addrs(fmt.Sprintf("93.184.%d.%d", i/200, i%200+1)), now.Add(time.Duration(i)*time.Second))
	}
	s.Trim(now.Add(time.Hour))
	if len(s) != maxSeen || s["93.184.0.1"] != 0 {
		t.Fatal("the oldest must go first:", len(s))
	}
}

func TestAddressNames(t *testing.T) {
	got := AddressNames("google.com")
	if got[0] != "google.com" || got[1] != "www.google.com" {
		t.Fatal(got)
	}
}
