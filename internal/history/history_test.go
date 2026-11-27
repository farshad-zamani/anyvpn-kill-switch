package history

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRecordPersistRemove(t *testing.T) {
	path := filepath.Join(t.TempDir(), "h.json")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	a, b := netip.MustParseAddr("203.0.113.1"), netip.MustParseAddr("203.0.113.2")
	s.Record(a, "DE", 100, "Example", t0)
	s.Record(b, "NL", 0, "", t0.Add(time.Second))
	s.Record(netip.MustParseAddr("::ffff:203.0.113.1"), "", 0, "", t0.Add(time.Hour))
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	list := s.List()
	if len(list) != 2 || list[0].IP != a || list[0].Country != "DE" || list[0].Org != "Example" ||
		!list[0].First.Equal(t0) || !list[0].Last.Equal(t0.Add(time.Hour)) {
		t.Fatalf("%+v", list)
	}
	s.Remove(a)
	if len(s.List()) != 1 {
		t.Fatal("not removed")
	}
}

func TestLimitDropsTheOldest(t *testing.T) {
	s, _ := Open(filepath.Join(t.TempDir(), "h.json"))
	t0 := time.Unix(1000, 0)
	for i := range Limit + 5 {
		ip := netip.AddrFrom4([4]byte{198, 18, byte(i >> 8), byte(i)})
		s.Record(ip, "DE", 1, "x", t0.Add(time.Duration(i)*time.Second))
	}
	list := s.List()
	if len(list) != Limit || list[len(list)-1].IP != netip.AddrFrom4([4]byte{198, 18, 0, 5}) {
		t.Fatal(len(list), list[len(list)-1].IP)
	}
}

func TestDamagedFileIsReported(t *testing.T) {
	path := filepath.Join(t.TempDir(), "h.json")
	os.WriteFile(path, []byte("{nonsense"), 0o644)
	s, err := Open(path)
	if err == nil || len(s.List()) != 0 {
		t.Fatal(err)
	}
}
