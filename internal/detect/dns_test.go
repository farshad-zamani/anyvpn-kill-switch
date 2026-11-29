package detect

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"
)

// fakeDNS answers every query with a CNAME and then the given address, using
// name compression the way real servers do.
func fakeDNS(t *testing.T, v4, v6 netip.Addr) string {
	c, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := c.ReadFrom(buf)
			if err != nil {
				return
			}
			q := buf[:n]
			end := skipName(q, 12) + 4
			kind := binary.BigEndian.Uint16(q[end-4:])
			addr := v4
			if kind == dnsAAAA {
				addr = v6
			}
			r := []byte{q[0], q[1], 0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 0}
			r = append(r, q[12:end]...)
			// the name is an alias: x -> alias.<name>
			r = append(r, 0xC0, 0x0C, 0, 5, 0, 1, 0, 0, 0, 60, 0, 8, 5, 'a', 'l', 'i', 'a', 's', 0xC0, 0x0C)
			raw := addr.AsSlice()
			r = append(r, 0xC0, 0x0C, byte(kind>>8), byte(kind), 0, 1, 0, 0, 0, 60, 0, byte(len(raw)))
			r = append(r, raw...)
			c.WriteTo(r, from)
		}
	}()
	return c.LocalAddr().String()
}

func TestAskDNS(t *testing.T) {
	v4, v6 := netip.MustParseAddr("142.250.1.2"), netip.MustParseAddr("2a00:1450::5")
	server := fakeDNS(t, v4, v6)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for network, want := range map[string]netip.Addr{"ip4": v4, "ip6": v6} {
		got, err := askDNS(ctx, net.Dialer{}, server, network, "www.google.com")
		if err != nil || !slices.Equal(got, []netip.Addr{want}) {
			t.Fatal(network, got, err)
		}
	}
}

func TestDNSAnswersSurviveDamage(t *testing.T) {
	q, err := dnsQuery(7, "example.com", dnsA)
	if err != nil {
		t.Fatal(err)
	}
	r := append([]byte{}, q...)
	r[2] |= 0x80
	r[7] = 1
	r = append(r, 0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4, 93, 184, 1, 2)
	if got, err := dnsAnswers(r, 7, dnsA); err != nil || got[0].String() != "93.184.1.2" {
		t.Fatal(got, err)
	}
	if _, err := dnsAnswers(r, 8, dnsA); err == nil {
		t.Fatal("accepted another query's answer")
	}
	for i := range r {
		dnsAnswers(r[:i], 7, dnsA)
		damaged := slices.Clone(r)
		damaged[i] ^= 0xff
		dnsAnswers(damaged, 7, dnsA)
	}
	if _, err := dnsQuery(1, "a..b", dnsA); err == nil {
		t.Fatal("empty label")
	}
}
