package sites

// While a site is blocked it resolves to this computer. A small listener there
// learns which site was asked for, so that the user can be told why it does not
// open. It never forwards anything.

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"time"
)

const maxHello = 16 << 10

// serverName reads the site a connection asks for from its first bytes: the TLS
// server name or the HTTP Host header. more reports that it needs more bytes.
func serverName(b []byte) (name string, tls, more bool) {
	if len(b) == 0 {
		return "", false, true
	}
	if b[0] == 22 { // a TLS handshake record
		name, more = helloName(b)
		return name, true, more
	}
	head, _, whole := bytes.Cut(b, []byte("\r\n\r\n"))
	if !whole {
		return "", false, len(b) < maxHello
	}
	for _, line := range strings.Split(string(head), "\r\n") {
		k, v, ok := strings.Cut(line, ":")
		if ok && strings.EqualFold(k, "Host") {
			v = strings.TrimSpace(v)
			if h, _, err := net.SplitHostPort(v); err == nil {
				v = h
			}
			return strings.ToLower(v), false, false
		}
	}
	return "", false, false
}

// helloName walks a TLS ClientHello to its server name extension.
func helloName(b []byte) (string, bool) {
	// the hello can span several records: join their contents
	var h []byte
	for len(b) >= 5 && b[0] == 22 {
		n := int(binary.BigEndian.Uint16(b[3:]))
		if len(b) < 5+n {
			h = append(h, b[5:]...)
			break
		}
		h = append(h, b[5:5+n]...)
		b = b[5+n:]
	}
	if len(h) < 4 {
		return "", true
	}
	if h[0] != 1 {
		return "", false
	}
	total := int(h[1])<<16 | int(h[2])<<8 | int(h[3])
	if total > maxHello {
		return "", false
	}
	if len(h) < 4+total {
		return "", true
	}
	r := reader{h[4 : 4+total], true}
	r.take(2 + 32)   // version, random
	r.take(r.num(1)) // session id
	r.take(r.num(2)) // cipher suites
	r.take(r.num(1)) // compression
	ext := reader{r.take(r.num(2)), r.ok}
	for ext.ok && len(ext.b) >= 4 {
		typ := ext.num(2)
		data := reader{ext.take(ext.num(2)), ext.ok}
		if typ != 0 {
			continue
		}
		data.take(2) // list length
		kind := data.num(1)
		name := data.take(data.num(2))
		if data.ok && kind == 0 {
			return strings.ToLower(string(name)), false
		}
	}
	return "", false
}

type reader struct {
	b  []byte
	ok bool
}

func (r *reader) take(n int) []byte {
	if !r.ok || n < 0 || n > len(r.b) {
		r.ok = false
		return nil
	}
	out := r.b[:n]
	r.b = r.b[n:]
	return out
}

func (r *reader) num(n int) int {
	v := 0
	for _, c := range r.take(n) {
		v = v<<8 | int(c)
	}
	return v
}

// Server tells what blocked sites are asked for.
type Server struct {
	OnVisit func(host string)        // a connection asked for host
	Page    func(host string) string // the page shown for plain HTTP
}

// Serve accepts connections until the listener is closed.
func (s *Server) Serve(l net.Listener) {
	slots := make(chan struct{}, 64)
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		select {
		case slots <- struct{}{}:
			go func() {
				defer func() { <-slots }()
				s.handle(c)
			}()
		default:
			c.Close()
		}
	}
}

func (s *Server) handle(c net.Conn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	r := bufio.NewReader(c)
	var seen []byte
	buf := make([]byte, 4096)
	for len(seen) < maxHello {
		n, err := r.Read(buf)
		seen = append(seen, buf[:n]...)
		name, tls, more := serverName(seen)
		if !more {
			if name == "" {
				return
			}
			if s.OnVisit != nil {
				s.OnVisit(name)
			}
			// a secured connection cannot be answered without the site's
			// certificate; it is just closed
			if !tls && s.Page != nil {
				page := s.Page(name)
				fmt.Fprintf(c, "HTTP/1.1 403 Forbidden\r\nContent-Type: text/html; charset=utf-8\r\n"+
					"Cache-Control: no-store\r\nConnection: close\r\nContent-Length: %d\r\n\r\n", len(page))
				io.WriteString(c, page)
			}
			return
		}
		if err != nil {
			return
		}
	}
}

// question reads the name asked by a single plain DNS query and where the
// question ends.
func question(q []byte) (name string, end int, ok bool) {
	if len(q) < 12 || q[2]&0x80 != 0 || binary.BigEndian.Uint16(q[4:]) != 1 {
		return "", 0, false
	}
	var labels []string
	i := 12
	for {
		if i >= len(q) {
			return "", 0, false
		}
		n := int(q[i])
		if n == 0 {
			i++
			break
		}
		if n&0xC0 != 0 || i+1+n > len(q) {
			return "", 0, false
		}
		labels = append(labels, string(q[i+1:i+1+n]))
		i += 1 + n
	}
	if i+4 > len(q) {
		return "", 0, false
	}
	return strings.ToLower(strings.Join(labels, ".")), i + 4, true
}

// Answer is the reply to a DNS query: ip(name) for an IPv4 address question, no
// record for any other, so that names under a blocked domain also lead here. It
// returns nil for anything that is not a single plain question.
func Answer(q []byte, ip func(name string) netip.Addr) []byte {
	name, end, ok := question(q)
	if !ok {
		return nil
	}
	asked := q[12:end]
	isA := binary.BigEndian.Uint16(q[end-4:]) == 1 && binary.BigEndian.Uint16(q[end-2:]) == 1
	var addr netip.Addr
	if isA {
		addr = ip(name)
		isA = addr.Is4()
	}
	out := []byte{q[0], q[1], 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0}
	if isA {
		out[7] = 1
	}
	out = append(out, asked...)
	if isA {
		a := addr.As4()
		// name: pointer to the question; type A, class IN, no caching
		out = append(out, 0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4)
		out = append(out, a[:]...)
	}
	return out
}

// ServeDNS answers queries until the socket is closed.
func ServeDNS(c net.PacketConn, ip func(name string) netip.Addr) {
	buf := make([]byte, 1500)
	for {
		n, from, err := c.ReadFrom(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			// Windows reports a refused earlier reply here: keep serving
			if strings.Contains(err.Error(), "forcibly closed") {
				continue
			}
			return
		}
		if reply := Answer(buf[:n], ip); reply != nil {
			c.WriteTo(reply, from)
		}
	}
}
