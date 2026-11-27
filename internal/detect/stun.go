package detect

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"time"
)

// STUN (RFC 5389) tells us our public address in a single UDP round trip of
// about 100 bytes, far cheaper than an HTTPS request.

const (
	stunCookie        = 0x2112A442
	stunRequest       = 0x0001
	stunSuccess       = 0x0101
	stunMapped        = 0x0001
	stunXorMapped     = 0x0020
	stunHeaderLen     = 20
	stunRetransmit    = 400 * time.Millisecond
	stunMaxRetransmit = 2
)

func stunBindingRequest(txid [12]byte) []byte {
	b := make([]byte, stunHeaderLen)
	binary.BigEndian.PutUint16(b[0:], stunRequest)
	binary.BigEndian.PutUint32(b[4:], stunCookie)
	copy(b[8:], txid[:])
	return b
}

func stunParse(b []byte, txid [12]byte) (netip.Addr, error) {
	bad := errors.New("not a STUN answer to our request")
	if len(b) < stunHeaderLen || binary.BigEndian.Uint16(b) != stunSuccess ||
		binary.BigEndian.Uint32(b[4:]) != stunCookie || !bytes.Equal(b[8:20], txid[:]) {
		return netip.Addr{}, bad
	}
	length := int(binary.BigEndian.Uint16(b[2:]))
	if length > len(b)-stunHeaderLen {
		return netip.Addr{}, bad
	}
	attrs := b[stunHeaderLen : stunHeaderLen+length]
	var mapped netip.Addr
	for len(attrs) >= 4 {
		typ, n := binary.BigEndian.Uint16(attrs), int(binary.BigEndian.Uint16(attrs[2:]))
		if n > len(attrs)-4 {
			break
		}
		v := attrs[4 : 4+n]
		if (typ == stunXorMapped || typ == stunMapped) && n >= 8 {
			var raw []byte
			switch {
			case v[1] == 1:
				raw = bytes.Clone(v[4:8])
			case v[1] == 2 && n >= 20:
				raw = bytes.Clone(v[4:20])
			}
			if raw != nil {
				if typ == stunXorMapped {
					// XOR with the magic cookie followed by the transaction ID.
					for i := range raw {
						raw[i] ^= b[4+i]
					}
				}
				a, _ := netip.AddrFromSlice(raw)
				if typ == stunXorMapped {
					return a.Unmap(), nil
				}
				mapped = a.Unmap()
			}
		}
		step := 4 + (n+3)&^3 // attributes are padded to 4 bytes
		if step > len(attrs) {
			break
		}
		attrs = attrs[step:]
	}
	if mapped.IsValid() {
		return mapped, nil
	}
	return netip.Addr{}, errors.New("STUN answer carries no address")
}

// STUN asks server ("host:port") for our public IPv4 address over UDP. A new
// socket is used every time so the answer reflects the current path.
func (p *Prober) STUN(ctx context.Context, server string) (netip.Addr, error) {
	host, port, err := net.SplitHostPort(server)
	if err != nil {
		return netip.Addr{}, err
	}
	ips, err := p.Lookup(ctx, "ip4", host)
	if err != nil {
		return netip.Addr{}, err
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp4", net.JoinHostPort(ips[0].Unmap().String(), port))
	if err != nil {
		return netip.Addr{}, err
	}
	defer conn.Close()
	a, err := stunExchange(ctx, conn)
	if err != nil {
		return netip.Addr{}, err
	}
	if !Public(a) {
		return netip.Addr{}, errors.New("not a public address: " + a.String())
	}
	return a, nil
}

// stunExchange sends one request, repeating it because UDP packets get lost.
func stunExchange(ctx context.Context, conn net.Conn) (netip.Addr, error) {
	var txid [12]byte
	if _, err := rand.Read(txid[:]); err != nil {
		return netip.Addr{}, err
	}
	req := stunBindingRequest(txid)
	buf := make([]byte, 1024)
	var last error
	for try := 0; try <= stunMaxRetransmit; try++ {
		if ctx.Err() != nil {
			return netip.Addr{}, ctx.Err()
		}
		if _, err := conn.Write(req); err != nil {
			return netip.Addr{}, err
		}
		deadline := time.Now().Add(stunRetransmit << try)
		if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
			deadline = d
		}
		conn.SetReadDeadline(deadline)
		for {
			n, err := conn.Read(buf)
			if err != nil {
				last = err
				var ne net.Error
				if !errors.As(err, &ne) || !ne.Timeout() {
					return netip.Addr{}, err
				}
				break
			}
			if a, err := stunParse(buf[:n], txid); err == nil {
				return a, nil
			}
		}
	}
	return netip.Addr{}, last
}
