package sites

// On Linux and macOS the system is told to ask the program for the protected
// domains and their subdomains (or its queries are redirected here), so this
// responder answers them, and passes on or refuses every other name.

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"time"
)

// Resolver answers DNS queries.
type Resolver struct {
	// Protected gives the address a protected name points to.
	Protected func(name string) (netip.Addr, bool)
	// Forward lists the servers other names are asked from. With none they are
	// refused, which makes the system use its own servers.
	Forward func() []netip.AddrPort
	// Dialer reaches those servers.
	Dialer net.Dialer
}

const refused = 5

// Reply answers the query q, or returns nil for what is not a plain query.
func (r *Resolver) Reply(ctx context.Context, q []byte, network string) []byte {
	name, end, ok := question(q)
	if !ok {
		return nil
	}
	if ip, protected := r.Protected(name); protected {
		return Answer(q, func(string) netip.Addr { return ip })
	}
	var servers []netip.AddrPort
	if r.Forward != nil {
		servers = r.Forward()
	}
	for _, s := range servers {
		if reply := r.ask(ctx, network, s, q); reply != nil {
			return reply
		}
	}
	code := byte(refused)
	if len(servers) > 0 {
		code = 2 // no server answered
	}
	out := []byte{q[0], q[1], 0x81, 0x80 | code, 0, 1, 0, 0, 0, 0, 0, 0}
	return append(out, q[12:end]...)
}

// ask passes the query on unchanged and returns the answer to it.
func (r *Resolver) ask(ctx context.Context, network string, server netip.AddrPort, q []byte) []byte {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	c, err := r.Dialer.DialContext(ctx, network, server.String())
	if err != nil {
		return nil
	}
	defer c.Close()
	if end, ok := ctx.Deadline(); ok {
		c.SetDeadline(end)
	}
	if network == "tcp" {
		if _, err := c.Write(framed(q)); err != nil {
			return nil
		}
		reply, err := unframe(c)
		if err != nil || len(reply) < 12 || reply[0] != q[0] || reply[1] != q[1] {
			return nil
		}
		return reply
	}
	if _, err := c.Write(q); err != nil {
		return nil
	}
	buf := make([]byte, 65535)
	for {
		n, err := c.Read(buf)
		if err != nil {
			return nil
		}
		if n >= 12 && buf[0] == q[0] && buf[1] == q[1] && buf[2]&0x80 != 0 {
			return buf[:n]
		}
	}
}

// framed puts the two byte length that DNS over TCP uses before a message.
func framed(m []byte) []byte {
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(m))), m...)
}

func unframe(r io.Reader) ([]byte, error) {
	var n [2]byte
	if _, err := io.ReadFull(r, n[:]); err != nil {
		return nil, err
	}
	m := make([]byte, binary.BigEndian.Uint16(n[:]))
	_, err := io.ReadFull(r, m)
	return m, err
}

// ServeUDP answers queries until the socket is closed.
func (r *Resolver) ServeUDP(c net.PacketConn) {
	slots := make(chan struct{}, 128)
	buf := make([]byte, 4096)
	for {
		n, from, err := c.ReadFrom(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			return
		}
		q := append([]byte(nil), buf[:n]...)
		select {
		case slots <- struct{}{}:
		default:
			continue // too many at once: the system asks again
		}
		go func() {
			defer func() { <-slots }()
			if reply := r.Reply(context.Background(), q, "udp"); reply != nil {
				c.WriteTo(reply, from)
			}
		}()
	}
}

// ServeTCP answers queries over TCP until the listener is closed.
func (r *Resolver) ServeTCP(l net.Listener) {
	slots := make(chan struct{}, 64)
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		select {
		case slots <- struct{}{}:
		default:
			c.Close()
			continue
		}
		go func() {
			defer func() { <-slots }()
			defer c.Close()
			for {
				c.SetDeadline(time.Now().Add(5 * time.Second))
				q, err := unframe(c)
				if err != nil {
					return
				}
				reply := r.Reply(context.Background(), q, "tcp")
				if reply == nil {
					return
				}
				if _, err := c.Write(framed(reply)); err != nil {
					return
				}
			}
		}()
	}
}
