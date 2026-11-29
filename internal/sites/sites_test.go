package sites

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestNormalize(t *testing.T) {
	for in, want := range map[string]string{
		"example.com":                         "example.com",
		" https://WWW.Example.com/a/b?c=1 ":   "example.com",
		"*.example.co.uk":                     "example.co.uk",
		"user@mail.example.com:8443":          "mail.example.com",
		"example.com.":                        "example.com",
		"xn--mgba3a4f16a.ir":                  "xn--mgba3a4f16a.ir",
		"sub.domain_with-marks.example.org#x": "sub.domain_with-marks.example.org",
	} {
		got, err := Normalize(in)
		if err != nil || got != want {
			t.Errorf("%q: got %q, %v", in, got, err)
		}
	}
	for _, bad := range []string{"", "localhost", "1.2.3.4", "2001:db8::1", "exa mple.com", "-a.com", "a..com",
		"example.123", "مثال.ir", "a.com'; rm", strings.Repeat("a", 70) + ".com"} {
		if got, err := Normalize(bad); err == nil {
			t.Errorf("%q accepted as %q", bad, got)
		}
	}
}

func TestMatchAndNeeded(t *testing.T) {
	list := []string{"example.com", "mail.test.org"}
	for host, want := range map[string]string{"example.com": "example.com", "A.B.Example.com.": "example.com",
		"mail.test.org": "mail.test.org", "test.org": "", "badexample.com": ""} {
		got, _ := Match(host, list)
		if got != want {
			t.Errorf("%s: %q", host, got)
		}
	}
	probes := []string{"www.google.com", "api.ipify.org"}
	if h, ok := Needed("google.com", probes); !ok || h != "www.google.com" {
		t.Fatal(h, ok)
	}
	if _, ok := Needed("mail.google.com", probes); ok {
		t.Fatal("mail.google.com blocks no check")
	}
}

func fixed(ip string) func(int) string { return func(int) string { return ip } }

func TestOwnAddresses(t *testing.T) {
	for _, i := range []int{0, 1, 199, 200, Max - 1} {
		got, ok := Index(Address(i))
		if !ok || got != i {
			t.Fatal(i, Address(i), got, ok)
		}
	}
	if Address(0).String() != Sink {
		t.Fatal(Address(0))
	}
	for _, other := range []string{"127.0.0.1", "127.53.0.1", "127.53.10.0", "10.53.10.1", "::1"} {
		if _, ok := Index(netip.MustParseAddr(other)); ok {
			t.Fatal(other)
		}
	}
}

func TestHostsFile(t *testing.T) {
	own := "# comment\r\n127.0.0.1 localhost\r\n10.0.0.1 mine.test\r\n"
	blocked := WithBlock(own, []string{"example.com"}, fixed(Sink))
	if !strings.HasPrefix(blocked, begin) || !strings.HasSuffix(blocked, own) {
		t.Fatal(blocked)
	}
	for _, line := range []string{Sink + " example.com\r\n", ":: example.com\r\n", Sink + " www.example.com\r\n", Sink + " app.example.com\r\n"} {
		if !strings.Contains(blocked, line) {
			t.Fatal("missing", line)
		}
	}
	// writing again replaces, and removing gives the file back exactly
	each := WithBlock(blocked, []string{"a.test", "b.test"}, func(i int) string { return Address(i).String() })
	if !strings.Contains(each, Address(1).String()+" www.b.test\r\n") || WithoutBlock(each) != own {
		t.Fatal(each)
	}
	again := WithBlock(each, []string{"other.org"}, fixed(Nowhere))
	if strings.Contains(again, "example.com") || strings.Count(again, begin) != 1 {
		t.Fatal(again)
	}
	if got := WithoutBlock(again); got != own {
		t.Fatalf("%q", got)
	}
	if got := WithBlock(again, nil, fixed(Sink)); got != own {
		t.Fatalf("%q", got)
	}
	// a lost end mark must not take the user's entries with it
	broken := begin + "\r\n" + Sink + " example.com\r\n" + own
	if got := WithoutBlock(broken); got != own {
		t.Fatalf("%q", got)
	}
	if got := WithBlock("\ufeff"+own, []string{"example.com"}, fixed(Sink)); !strings.HasPrefix(got, "\ufeff"+begin) {
		t.Fatalf("%q", got[:60])
	}
}

func TestProxyBypass(t *testing.T) {
	list, added := WithBypass("<local>;*.example.com", []string{"example.com"})
	if !slices.Equal(added, []string{"example.com"}) || list != "example.com;<local>;*.example.com" {
		t.Fatal(list, added)
	}
	// only what was added is taken out again
	if got := WithoutBypass(list, added); got != "<local>;*.example.com" {
		t.Fatal(got)
	}
	list, added = WithBypass("", []string{"a.com"})
	if list != "a.com;*.a.com" || len(added) != 2 || WithoutBypass(list, added) != "" {
		t.Fatal(list, added)
	}
}

// The sink learns the site from a real TLS client and from a real HTTP request.
func TestServerLearnsTheSite(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	seen := make(chan string, 4)
	s := &Server{OnVisit: func(h string) { seen <- h }, Page: func(h string) string { return "blocked " + h }}
	go s.Serve(l)
	next := func() string {
		select {
		case h := <-seen:
			return h
		case <-time.After(3 * time.Second):
			t.Fatal("nothing seen")
			return ""
		}
	}

	d := &tls.Dialer{Config: &tls.Config{ServerName: "Secure.Example.com"}}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, err := d.DialContext(ctx, "tcp", l.Addr().String()); err == nil {
		t.Fatal("the handshake must fail")
	}
	if got := next(); got != "secure.example.com" {
		t.Fatal(got)
	}

	req, _ := http.NewRequest("GET", "http://"+l.Addr().String()+"/", nil)
	req.Host = "plain.example.com"
	resp, err := (&http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{Proxy: nil}}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 403 || string(body) != "blocked plain.example.com" || next() != "plain.example.com" {
		t.Fatal(resp.Status, string(body))
	}

	// junk does nothing
	c, _ := net.Dial("tcp", l.Addr().String())
	c.Write([]byte{22, 3, 1, 0xff, 0xff, 1, 0xff, 0xff, 0xff})
	c.Close()
}

func TestHelloParserSurvivesDamage(t *testing.T) {
	// every truncation and every single damaged byte of a hello must be harmless
	client, server := net.Pipe()
	got := make(chan []byte, 1)
	go func() {
		b := make([]byte, 8192)
		n, _ := server.Read(b)
		got <- b[:n]
		server.Close()
	}()
	tls.Client(client, &tls.Config{ServerName: "example.com"}).Handshake()
	hello := <-got
	if name, _, more := serverName(hello); name != "example.com" || more {
		t.Fatal(name, more)
	}
	for i := range hello {
		serverName(hello[:i])
		damaged := slices.Clone(hello)
		damaged[i] ^= 0xff
		serverName(damaged)
	}
}

func TestDNSAnswer(t *testing.T) {
	ip := netip.MustParseAddr(Sink)
	c, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	var asked string
	one := func(name string) netip.Addr { asked = name; return ip }
	go ServeDNS(c, one)
	// the system resolver code of Go checks the answers for us
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "udp", c.LocalAddr().String())
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ips, err := r.LookupNetIP(ctx, "ip4", "deep.sub.blocked-site.test.")
	if err != nil || len(ips) != 1 || ips[0].Unmap() != ip || asked != "deep.sub.blocked-site.test" {
		t.Fatal(ips, err, asked)
	}
	for _, junk := range [][]byte{nil, {1, 2, 3}, make([]byte, 12), {0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 63}} {
		if Answer(junk, one) != nil {
			t.Fatal("answered", junk)
		}
	}
}
