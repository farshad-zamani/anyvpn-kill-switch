// Package detect finds out which public address traffic leaves through, and
// notices as early as possible when that may have changed.
package detect

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"anyvpn/internal/policy"
)

// Timeout is the longest a single address check may take. A check needs about
// five round trips (name, connection, encryption, question); a link that is
// busy with a large upload can make each of them take a second, and an answer
// that comes late still proves the address.
const Timeout = 6 * time.Second

const (
	dnsRefresh = time.Minute      // older answers are refreshed in the background
	dnsExpire  = 10 * time.Minute // older answers are looked up again before use
)

// Result is what a service reported about us.
type Result struct {
	IP      netip.Addr
	Country string // only some services report it
}

// Public reports whether a can be an address on the public Internet.
func Public(a netip.Addr) bool {
	return a.IsValid() && a.IsGlobalUnicast() && !a.IsPrivate() && a.Zone() == ""
}

// ParseResponse accepts a bare address or a Cloudflare "trace" body.
// Private and special addresses are rejected so captive or filter pages cannot pass.
func ParseResponse(body string) (Result, error) {
	var r Result
	body = strings.TrimSpace(body)
	if strings.Contains(body, "\n") {
		found := ""
		for _, l := range strings.Split(body, "\n") {
			l = strings.TrimSpace(l)
			if v, ok := strings.CutPrefix(l, "ip="); ok {
				found = v
			}
			// XX is "unknown" and T1 is "Tor" in Cloudflare's notation.
			if v, ok := strings.CutPrefix(l, "loc="); ok && len(v) == 2 && v != "XX" {
				r.Country = strings.ToUpper(v)
			}
		}
		body = found
	}
	a, err := netip.ParseAddr(body)
	if err != nil {
		return Result{}, errors.New("response is not an IP address")
	}
	a = a.Unmap()
	if !Public(a) {
		return Result{}, errors.New("not a public address: " + a.String())
	}
	r.IP = a
	return r, nil
}

// ProxyURL converts the Windows "ProxyServer" value to the proxy a browser would use for HTTPS.
func ProxyURL(server string) *url.URL {
	server = strings.TrimSpace(server)
	if server == "" {
		return nil
	}
	pick, scheme := server, "http"
	if strings.Contains(server, "=") {
		m := map[string]string{}
		for _, p := range strings.Split(server, ";") {
			if k, v, ok := strings.Cut(strings.TrimSpace(p), "="); ok {
				m[strings.ToLower(k)] = v
			}
		}
		switch {
		case m["https"] != "":
			pick = m["https"]
		case m["http"] != "":
			pick = m["http"]
		case m["socks"] != "":
			pick, scheme = m["socks"], "socks5"
		default:
			return nil
		}
	}
	if !strings.Contains(pick, "://") {
		pick = scheme + "://" + pick
	}
	u, err := url.Parse(pick)
	if err != nil || u.Host == "" {
		return nil
	}
	if u.Scheme == "socks" {
		u.Scheme = "socks5"
	}
	return u
}

type dnsEntry struct {
	ips        []netip.Addr
	at         time.Time
	refreshing bool
}

type stat struct {
	latency time.Duration
	fails   int
}

// Prober asks external services which address they see. Every request uses a
// fresh connection, so it always follows the current network path.
type Prober struct {
	mu       sync.Mutex
	dns      map[string]*dnsEntry
	proxy    *url.URL
	services map[policy.Channel][]string
	stats    map[string]*stat
	next     map[policy.Channel]int
	sessions tls.ClientSessionCache
	agent    string

	// Servers lists the DNS servers of the local adapters. It may be nil.
	// Set it before the prober is used.
	Servers func() []netip.Addr

	// Control, if set, is applied to every socket the prober opens, for example to
	// mark them so that the kill switch lets them through. Names are then only
	// asked from Servers: the system resolver's own queries are not marked and
	// would be blocked. Set it before the prober is used.
	Control func(network, address string, c syscall.RawConn) error
}

// Dialer makes the sockets of this program.
func (p *Prober) Dialer() net.Dialer { return net.Dialer{Control: p.Control} }

// NewProber uses the given IPv4 and IPv6 services.
func NewProber(services4, services6 []string, userAgent string) *Prober {
	return &Prober{
		dns:      map[string]*dnsEntry{},
		services: map[policy.Channel][]string{policy.IPv4: services4, policy.IPv6: services6, policy.Proxy: services4},
		stats:    map[string]*stat{},
		next:     map[policy.Channel]int{},
		sessions: tls.NewLRUClientSessionCache(64),
		agent:    userAgent,
	}
}

// SetProxy sets the system proxy to check, or nil.
func (p *Prober) SetProxy(u *url.URL) {
	p.mu.Lock()
	p.proxy = u
	p.mu.Unlock()
}

// Proxy returns the system proxy being checked, or nil.
func (p *Prober) Proxy() *url.URL {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.proxy
}

// Next returns services in turn, preferring those that are answering quickly.
// Every sixth call takes the next one from the full list, so that a service that
// recovered is used again.
func (p *Prober) Next(c policy.Channel) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	all := p.services[c]
	if len(all) == 0 {
		return ""
	}
	n := p.next[c]
	p.next[c]++
	if n%6 == 5 {
		return all[(n/6)%len(all)]
	}
	var good []string
	for _, s := range all {
		if st := p.stats[string(c)+s]; st == nil || st.fails < 2 {
			good = append(good, s)
		}
	}
	if len(good) == 0 {
		return all[n%len(all)]
	}
	latency := func(s string) time.Duration {
		if st := p.stats[string(c)+s]; st != nil {
			return st.latency
		}
		return 0 // untried services get a chance first
	}
	sort.SliceStable(good, func(i, j int) bool { return latency(good[i]) < latency(good[j]) })
	// Rotate among the best three: different services may be routed differently.
	return good[n%min(len(good), 3)]
}

func (p *Prober) record(c policy.Channel, service string, d time.Duration, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	k := string(c) + service
	st := p.stats[k]
	if st == nil {
		st = &stat{}
		p.stats[k] = st
	}
	if err != nil {
		st.fails++
		return
	}
	st.fails = 0
	if st.latency == 0 {
		st.latency = d
	} else {
		st.latency = (3*st.latency + d) / 4
	}
}

// Lookup resolves host for network "ip4" or "ip6". Recent answers are returned
// at once so that a check is never delayed by DNS right after a network change.
// Private answers (filtering pages, poisoned DNS) are discarded.
func (p *Prober) Lookup(ctx context.Context, network, host string) ([]netip.Addr, error) {
	if a, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{a}, nil
	}
	key := network + "|" + host
	p.mu.Lock()
	old := p.dns[key]
	var ips []netip.Addr
	var age time.Duration
	refresh := false
	if old != nil {
		ips, age = old.ips, time.Since(old.at)
		if age >= dnsRefresh && age < dnsExpire && !old.refreshing {
			old.refreshing, refresh = true, true
		}
	}
	p.mu.Unlock()
	if ips != nil && age < dnsExpire {
		if refresh {
			go func() {
				if _, err := p.resolve(context.Background(), key, network, host); err != nil {
					p.mu.Lock()
					if e := p.dns[key]; e != nil {
						e.refreshing = false
					}
					p.mu.Unlock()
				}
			}()
		}
		return ips, nil
	}
	fresh, err := p.resolve(ctx, key, network, host)
	if err != nil && ips != nil {
		return ips, nil
	}
	return fresh, err
}

// publicDNS is asked only when no resolver of this computer gave an answer.
var publicDNS = []string{"1.1.1.1:53", "8.8.8.8:53"}

type lookup func(ctx context.Context) ([]netip.Addr, error)

// lookups returns every way of resolving a name that may work right now. No
// single one is reliable here: the Windows resolver cannot send queries while the
// gate is closed, VPNs commonly drop queries that do not go to their own DNS
// server, and a protected site is pointed nowhere for ordinary lookups.
func (p *Prober) lookups(network, host string) []lookup {
	with := func(r *net.Resolver) lookup {
		return func(ctx context.Context) ([]netip.Addr, error) { return r.LookupNetIP(ctx, network, host) }
	}
	var out []lookup
	if p.Control == nil {
		out = []lookup{
			with(net.DefaultResolver),           // Windows itself: knows what the VPN set up
			with(&net.Resolver{PreferGo: true}), // queries sent by this process, permitted while blocked
		}
	}
	if p.Servers == nil {
		return out
	}
	for i, server := range p.Servers() {
		if i == 4 {
			break
		}
		addr := net.JoinHostPort(server.String(), "53")
		if p.Control == nil {
			out = append(out, with(&net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, network, addr)
			}}))
		}
		out = append(out, func(ctx context.Context) ([]netip.Addr, error) { return askDNS(ctx, p.Dialer(), addr, network, host) })
	}
	return out
}

// first runs the lookups at once and takes the first usable answer. Private and
// loopback answers (filtering pages, a blocked site) are not usable.
func first(ctx context.Context, host string, list []lookup) ([]netip.Addr, error) {
	ctx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer cancel()
	type answer struct {
		ips []netip.Addr
		err error
	}
	ch := make(chan answer, len(list))
	for _, l := range list {
		go func(l lookup) {
			ips, err := l(ctx)
			ips = slices.DeleteFunc(ips, func(a netip.Addr) bool { return !Public(a.Unmap()) })
			if err == nil && len(ips) == 0 {
				err = errors.New("no public addresses for " + host)
			}
			ch <- answer{ips, err}
		}(l)
	}
	var last error
	for range list {
		a := <-ch
		if a.err == nil {
			return a.ips, nil
		}
		last = a.err
	}
	return nil, last
}

// Addresses asks every resolver for the current addresses of host, IPv4 and
// IPv6, past the hosts file and the cache. Servers answer with different
// addresses, so all of them are returned.
func (p *Prober) Addresses(ctx context.Context, host string) []netip.Addr {
	ctx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer cancel()
	var mu sync.Mutex
	var wg sync.WaitGroup
	var out []netip.Addr
	for _, network := range []string{"ip4", "ip6"} {
		for _, l := range p.lookups(network, host) {
			wg.Add(1)
			go func(l lookup) {
				defer wg.Done()
				ips, _ := l(ctx)
				mu.Lock()
				defer mu.Unlock()
				for _, a := range ips {
					if a = a.Unmap(); Public(a) && !slices.Contains(out, a) {
						out = append(out, a)
					}
				}
			}(l)
		}
	}
	wg.Wait()
	return out
}

// resolve finds the addresses of host and remembers them.
func (p *Prober) resolve(ctx context.Context, key, network, host string) ([]netip.Addr, error) {
	ips, err := first(ctx, host, p.lookups(network, host))
	if err != nil && ctx.Err() == nil {
		var fallback []lookup
		for _, server := range publicDNS {
			fallback = append(fallback, func(ctx context.Context) ([]netip.Addr, error) {
				return askDNS(ctx, p.Dialer(), server, network, host)
			})
		}
		ips, err = first(ctx, host, fallback)
	}
	if err != nil {
		return nil, err
	}
	p.mu.Lock()
	p.dns[key] = &dnsEntry{ips: ips, at: time.Now()}
	p.mu.Unlock()
	return ips, nil
}

// DialTCP connects to addr ("host:port") using address family "4" or "6".
func (p *Prober) DialTCP(ctx context.Context, family, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	ips, err := p.Lookup(ctx, "ip"+family, host)
	if err != nil {
		return nil, err
	}
	d := p.Dialer()
	var last error
	for i, ip := range ips {
		if i == 2 {
			break
		}
		dc, cancel := context.WithTimeout(ctx, 3*time.Second)
		conn, err := d.DialContext(dc, "tcp"+family, net.JoinHostPort(ip.Unmap().String(), port))
		cancel()
		if err == nil {
			return conn, nil
		}
		last = err
	}
	return nil, last
}

// Query asks one service for our address on channel c.
func (p *Prober) Query(ctx context.Context, c policy.Channel, service string) (Result, error) {
	start := time.Now()
	r, err := p.query(ctx, c, service)
	if !errors.Is(ctx.Err(), context.Canceled) {
		p.record(c, service, time.Since(start), err)
	}
	return r, err
}

func (p *Prober) query(ctx context.Context, c policy.Channel, service string) (Result, error) {
	ctx, cancel := context.WithTimeout(ctx, Timeout)
	defer cancel()
	tr := &http.Transport{
		DisableKeepAlives: true,
		TLSClientConfig:   &tls.Config{ClientSessionCache: p.sessions, MinVersion: tls.VersionTLS12},
	}
	if c == policy.Proxy {
		u := p.Proxy()
		if u == nil {
			return Result{}, errors.New("no system proxy")
		}
		tr.Proxy = http.ProxyURL(u)
		d := p.Dialer()
		tr.DialContext = d.DialContext
	} else {
		family := "4"
		if c == policy.IPv6 {
			family = "6"
		}
		tr.DialContext = func(ctx context.Context, _, addr string) (net.Conn, error) {
			return p.DialTCP(ctx, family, addr)
		}
	}
	client := &http.Client{
		Transport:     tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, service, nil)
	if err != nil {
		return Result{}, err
	}
	req.Header.Set("User-Agent", p.agent)
	resp, err := client.Do(req)
	if err != nil {
		return Result{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Result{}, errors.New(resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 2048))
	if err != nil {
		return Result{}, err
	}
	r, err := ParseResponse(string(b))
	if err != nil {
		return Result{}, err
	}
	if (c == policy.IPv4 && !r.IP.Is4()) || (c == policy.IPv6 && !r.IP.Is6()) {
		return Result{}, errors.New("wrong address family: " + r.IP.String())
	}
	return r, nil
}

// Sample is one answer collected by Survey.
type Sample struct {
	Channel policy.Channel
	Service string
	Result
}

// Survey asks every service on every channel. Once enough have answered it
// gives the rest only a short moment, so one blocked service cannot stall it.
func (p *Prober) Survey(ctx context.Context) []Sample {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	ch := make(chan *Sample)
	n := 0
	for _, c := range []policy.Channel{policy.IPv4, policy.IPv6, policy.Proxy} {
		if c == policy.Proxy && p.Proxy() == nil {
			continue
		}
		for _, s := range p.services[c] {
			n++
			go func(c policy.Channel, s string) {
				r, err := p.Query(ctx, c, s)
				if err != nil {
					ch <- nil
					return
				}
				ch <- &Sample{c, s, r}
			}(c, s)
		}
	}
	var out []Sample
	var deadline <-chan time.Time
	for ; n > 0; n-- {
		select {
		case s := <-ch:
			if s != nil {
				out = append(out, *s)
				if len(out) >= 3 && deadline == nil {
					deadline = time.After(900 * time.Millisecond)
				}
			}
		case <-deadline:
			cancel() // the remaining goroutines finish quickly and are drained
			deadline = nil
			n++
		}
	}
	return out
}
