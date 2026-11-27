package detect

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestParseResponse(t *testing.T) {
	for in, want := range map[string]string{
		"5.6.7.8\n":                      "5.6.7.8 ",
		"fl=1\nip=5.6.7.8\nloc=DE\n":     "5.6.7.8 DE",
		"fl=1\nip=5.6.7.8\nloc=XX\n":     "5.6.7.8 ",
		"2a01:4f8::1":                    "2a01:4f8::1 ",
		"ip=5.6.7.8\nts=2\nwarp=off\n\n": "5.6.7.8 ",
	} {
		r, err := ParseResponse(in)
		if err != nil || r.IP.String()+" "+r.Country != want {
			t.Error(in, r, err)
		}
	}
	for _, bad := range []string{"", "<html>\n</html>", "10.10.34.34", "127.0.0.1", "fe80::1", "5.6.7.8 x"} {
		if _, err := ParseResponse(bad); err == nil {
			t.Error("accepted", bad)
		}
	}
}

func TestProxyURL(t *testing.T) {
	for in, want := range map[string]string{
		"127.0.0.1:10809":              "http://127.0.0.1:10809",
		"http=a:1;https=b:2;socks=c:3": "http://b:2",
		"socks=127.0.0.1:1080":         "socks5://127.0.0.1:1080",
	} {
		if u := ProxyURL(in); u == nil || u.String() != want {
			t.Error(in, u)
		}
	}
}

func TestPathSignature(t *testing.T) {
	base := "if 1\nif 2\naddr 1 aa\naddr 2 bb\nroute 1 00000000/0 c0a80101 25\nroute 2 00000000/0 00000000 5\nbest 2"
	sig := PathSignature(base)
	same := "if 2\naddr 2 bb\naddr 1 cc\nroute 2 00000000/0 00000000 50\nroute 2 05060708/32 c0a80101 1\nbest 2"
	if PathSignature(same) != sig {
		t.Error("unrelated change moved the path")
	}
	dropped := "if 1\naddr 1 aa\nroute 1 00000000/0 c0a80101 25\nbest 1"
	if PathSignature(dropped) == sig {
		t.Error("tunnel drop not detected")
	}
}

// stunAnswer builds a success response with an XOR-MAPPED-ADDRESS.
func stunAnswer(req []byte, ip netip.Addr) []byte {
	a := ip.As4()
	b := make([]byte, 32)
	binary.BigEndian.PutUint16(b[0:], stunSuccess)
	binary.BigEndian.PutUint16(b[2:], 12)
	copy(b[4:20], req[4:20])
	binary.BigEndian.PutUint16(b[20:], stunXorMapped)
	binary.BigEndian.PutUint16(b[22:], 8)
	b[25] = 1
	for i := range a {
		b[28+i] = a[i] ^ req[4+i]
	}
	return b
}

func TestSTUNExchangeSurvivesLossAndJunk(t *testing.T) {
	srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	want := netip.MustParseAddr("5.6.7.8")
	go func() {
		buf := make([]byte, 100)
		for i := 0; ; i++ {
			n, from, err := srv.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if i == 0 {
				continue // lose the first request
			}
			srv.WriteToUDP([]byte("junk"), from)
			srv.WriteToUDP(stunAnswer(buf[:n], want), from)
		}
	}()
	conn, err := net.Dial("udp4", srv.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	got, err := stunExchange(ctx, conn)
	if err != nil || got != want {
		t.Fatal(got, err)
	}
}

func TestSTUNParseRejectsForeignAnswers(t *testing.T) {
	var txid, other [12]byte
	other[0] = 1
	req := stunBindingRequest(txid)
	ans := stunAnswer(req, netip.MustParseAddr("5.6.7.8"))
	if _, err := stunParse(ans, other); err == nil {
		t.Fatal("accepted another transaction")
	}
	for i := range len(ans) {
		stunParse(ans[:i], txid) // truncated input must not panic
	}
}

type sentinel struct {
	srv   *httptest.Server
	mu    sync.Mutex
	conns []net.Conn
	mode  atomic.Int32 // 0 normal, 1 announce close, 2 refuse
}

func newSentinel(t *testing.T) *sentinel {
	s := &sentinel{}
	s.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch s.mode.Load() {
		case 1:
			w.Header().Set("Connection", "close")
		case 2:
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	s.srv.Config.ConnState = func(c net.Conn, st http.ConnState) {
		if st == http.StateNew {
			s.mu.Lock()
			s.conns = append(s.conns, c)
			s.mu.Unlock()
		}
	}
	s.srv.StartTLS()
	t.Cleanup(s.srv.Close)
	return s
}

// cut closes the connections under TLS, without any notice: what a client sees
// when its network path dies.
func (s *sentinel) cut() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.conns {
		if tc, ok := c.(*tls.Conn); ok {
			tc.NetConn().Close()
		}
	}
	s.conns = nil
}

func (s *sentinel) tripwire(pulses *atomic.Int32, breaks chan string) *Tripwire {
	pool := x509.NewCertPool()
	pool.AddCert(s.srv.Certificate())
	return &Tripwire{
		Targets: []string{s.srv.URL + "/generate_204"},
		Dial: func(ctx context.Context, addr string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", addr)
		},
		TLS:     &tls.Config{RootCAs: pool},
		Beat:    30 * time.Millisecond,
		OnPulse: func() { pulses.Add(1) },
		OnBreak: func(r string) { breaks <- r },
	}
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatal("timed out waiting for " + what)
}

func TestTripwireAlarmsOnBrokenConnection(t *testing.T) {
	s := newSentinel(t)
	var pulses atomic.Int32
	breaks := make(chan string, 8)
	tw := s.tripwire(&pulses, breaks)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	tw.Start(ctx)
	waitFor(t, "heartbeats", func() bool { return pulses.Load() >= 3 })
	start := time.Now()
	s.cut()
	select {
	case why := <-breaks:
		t.Logf("alarm after %s: %s", time.Since(start), why)
		if time.Since(start) > time.Second {
			t.Fatal("alarm too slow")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no alarm")
	}
}

func TestTripwireStaysQuietOnAnnouncedCloseAndReset(t *testing.T) {
	s := newSentinel(t)
	var pulses atomic.Int32
	breaks := make(chan string, 8)
	tw := s.tripwire(&pulses, breaks)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	tw.Start(ctx)
	waitFor(t, "heartbeats", func() bool { return pulses.Load() >= 3 })

	s.mode.Store(1) // the server now announces every close
	n := pulses.Load()
	waitFor(t, "reconnects", func() bool { return pulses.Load() >= n+3 })
	s.mode.Store(0)
	n = pulses.Load()
	waitFor(t, "heartbeats", func() bool { return pulses.Load() >= n+4 })

	tw.Reset() // we drop them ourselves after a local network change
	n = pulses.Load()
	waitFor(t, "reconnects", func() bool { return pulses.Load() >= n+3 })

	select {
	case why := <-breaks:
		t.Fatal("unexpected alarm: " + why)
	default:
	}
}

func TestTripwireStaysQuietWhenServerRefuses(t *testing.T) {
	s := newSentinel(t)
	var pulses atomic.Int32
	breaks := make(chan string, 8)
	tw := s.tripwire(&pulses, breaks)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	tw.Start(ctx)
	waitFor(t, "heartbeats", func() bool { return pulses.Load() >= 3 })
	s.mode.Store(2)
	waitFor(t, "refusal", func() bool {
		st := tw.Status()
		return len(st) == 1 && !st[0].Up
	})
	select {
	case why := <-breaks:
		t.Fatal("unexpected alarm: " + why)
	default:
	}
}
