package geo

import (
	"net/netip"
	"testing"
)

func TestBuiltInDatabase(t *testing.T) {
	db, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	l := db.Locate(netip.MustParseAddr("8.8.8.8"))
	if l.Country != "US" || l.ASN != 15169 || l.Org == "" {
		t.Error("8.8.8.8:", l)
	}
	if l := db.Locate(netip.MustParseAddr("::ffff:8.8.8.8")); l.ASN != 15169 {
		t.Error("mapped form:", l)
	}
	if l := db.Locate(netip.MustParseAddr("2001:4860:4860::8888")); l.ASN != 15169 {
		t.Error("IPv6:", l)
	}
	if l := db.Locate(netip.MustParseAddr("10.1.2.3")); l.Country != "" || l.ASN != 0 {
		t.Error("private address got a location:", l)
	}
	for _, edge := range []string{"0.0.0.0", "255.255.255.255", "::", "ffff:ffff:ffff:ffff::1"} {
		db.Locate(netip.MustParseAddr(edge))
	}
	if !db.Known("DE") || db.Known("ZZ") || db.Known("QQ") {
		t.Error("country codes")
	}
}

func BenchmarkLocate(b *testing.B) {
	db, err := Load()
	if err != nil {
		b.Fatal(err)
	}
	ip := netip.MustParseAddr("93.184.216.34")
	for b.Loop() {
		db.Locate(ip)
	}
}

func BenchmarkLoad(b *testing.B) {
	for b.Loop() {
		if _, err := Load(); err != nil {
			b.Fatal(err)
		}
	}
}
