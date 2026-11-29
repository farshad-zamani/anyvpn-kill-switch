package detect

// The checks must find their services even when the user protects one of those
// names as a site: the hosts file and Windows' name resolution rules then point
// it nowhere. Go's own resolver reads the hosts file too, so names are also asked
// from DNS servers directly.

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"strings"
	"time"
)

const (
	dnsA    = 1
	dnsAAAA = 28
)

// dnsQuery builds a plain recursive query for host.
func dnsQuery(id uint16, host string, kind uint16) ([]byte, error) {
	b := make([]byte, 12, 64)
	binary.BigEndian.PutUint16(b, id)
	b[2] = 1 // recursion desired
	b[5] = 1 // one question
	for _, label := range strings.Split(strings.TrimSuffix(host, "."), ".") {
		if label == "" || len(label) > 63 {
			return nil, errors.New("not a name: " + host)
		}
		b = append(b, byte(len(label)))
		b = append(b, label...)
	}
	return append(b, 0, byte(kind>>8), byte(kind), 0, 1), nil
}

// skipName returns the position after the (possibly compressed) name at i.
func skipName(b []byte, i int) int {
	for i < len(b) {
		switch n := int(b[i]); {
		case n == 0:
			return i + 1
		case n&0xC0 == 0xC0:
			return i + 2
		default:
			i += 1 + n
		}
	}
	return len(b) + 1
}

// dnsAnswers reads the addresses of the wanted kind from a reply to query id.
func dnsAnswers(b []byte, id, kind uint16) ([]netip.Addr, error) {
	bad := errors.New("not an answer to our DNS query")
	if len(b) < 12 || binary.BigEndian.Uint16(b) != id || b[2]&0x80 == 0 {
		return nil, bad
	}
	if b[3]&0x0F != 0 {
		return nil, errors.New("the DNS server reports an error")
	}
	i := 12
	for range binary.BigEndian.Uint16(b[4:]) {
		i = skipName(b, i) + 4
	}
	var out []netip.Addr
	for range binary.BigEndian.Uint16(b[6:]) {
		i = skipName(b, i)
		if i+10 > len(b) {
			break
		}
		typ, class, n := binary.BigEndian.Uint16(b[i:]), binary.BigEndian.Uint16(b[i+2:]), int(binary.BigEndian.Uint16(b[i+8:]))
		i += 10
		if i+n > len(b) {
			break
		}
		if typ == kind && class == 1 {
			if a, ok := netip.AddrFromSlice(b[i : i+n]); ok && (kind == dnsA) == a.Is4() {
				out = append(out, a)
			}
		}
		i += n
	}
	if len(out) == 0 {
		return nil, errors.New("no address in the DNS answer")
	}
	return out, nil
}

// askDNS asks server ("address:port") for host, without the hosts file.
func askDNS(ctx context.Context, server, network, host string) ([]netip.Addr, error) {
	kind := uint16(dnsA)
	if network == "ip6" {
		kind = dnsAAAA
	}
	var random [2]byte
	if _, err := rand.Read(random[:]); err != nil {
		return nil, err
	}
	id := binary.BigEndian.Uint16(random[:])
	query, err := dnsQuery(id, host, kind)
	if err != nil {
		return nil, err
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", server)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	buf := make([]byte, 1500)
	var last error
	for try := range 3 { // UDP loses packets
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if _, err := conn.Write(query); err != nil {
			return nil, err
		}
		deadline := time.Now().Add(600 * time.Millisecond << try)
		if end, ok := ctx.Deadline(); ok && end.Before(deadline) {
			deadline = end
		}
		conn.SetReadDeadline(deadline)
		n, err := conn.Read(buf)
		if err != nil {
			last = err
			continue
		}
		ips, err := dnsAnswers(buf[:n], id, kind)
		if err == nil {
			return ips, nil
		}
		last = err
	}
	return nil, last
}
