package daemon

// VPN servers given by name are looked up by the program and written into the
// hosts file, so that the VPN finds them while name lookups are closed.

import (
	"context"
	"encoding/json"
	"maps"
	"net/netip"
	"os"
	"slices"
	"sync"
	"time"

	"anyvpn/internal/config"
	"anyvpn/internal/sites"
)

const serverRefresh = time.Minute

type serverList struct {
	mu    sync.Mutex
	path  string
	found map[string][]netip.Addr // addresses of the names, kept across restarts
}

func (l *serverList) load(path string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.path, l.found = path, map[string][]netip.Addr{}
	if b, err := os.ReadFile(path); err == nil {
		json.Unmarshal(b, &l.found)
	}
	if l.found == nil {
		l.found = map[string][]netip.Addr{}
	}
}

// addresses are the addresses of the given servers, as far as known.
func (l *serverList) addresses(servers []string) []netip.Addr {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []netip.Addr
	for _, s := range servers {
		if a, err := netip.ParseAddr(s); err == nil {
			out = append(out, a)
		} else {
			out = append(out, l.found[s]...)
		}
	}
	slices.SortFunc(out, netip.Addr.Compare)
	return slices.Compact(out)
}

// pins are the names among the given servers with their addresses.
func (l *serverList) pins(servers []string) map[string][]netip.Addr {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := map[string][]netip.Addr{}
	for _, s := range servers {
		if _, err := netip.ParseAddr(s); err != nil && len(l.found[s]) > 0 {
			out[s] = l.found[s]
		}
	}
	return out
}

// set records the addresses of name and reports whether they changed.
func (l *serverList) set(name string, ips []netip.Addr) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	slices.SortFunc(ips, netip.Addr.Compare)
	ips = slices.Compact(ips)
	if len(ips) == 0 || slices.Equal(l.found[name], ips) {
		return false
	}
	l.found[name] = ips
	if b, err := json.Marshal(maps.Clone(l.found)); err == nil {
		writeFile(l.path, b, 0o600)
	}
	return true
}

func (d *Daemon) settings(c *config.Config) Settings {
	return Settings{LockMode: c.LockAdapter, AllowLAN: c.AllowLAN, Servers: d.servers.addresses(c.VPNServers)}
}

// pinServers writes the hosts lines of the named VPN servers; with none it takes
// them out.
func (d *Daemon) pinServers(pins map[string][]netip.Addr) {
	if err := d.editHosts(func(old string) string { return sites.UnixHosts.WithPins(old, pins) }); err != nil {
		d.logf("VPN server names in the hosts file: %v", err)
	}
}

// resolveServers looks up the servers given by name.
func (d *Daemon) resolveServers(ctx context.Context, s *session) (changed bool) {
	for _, name := range d.snap.Load().VPNServers {
		if _, err := netip.ParseAddr(name); err == nil {
			continue
		}
		var ips []netip.Addr
		for _, family := range []string{"ip4", "ip6"} {
			c, cancel := context.WithTimeout(ctx, 4*time.Second)
			got, err := s.prober.Lookup(c, family, name)
			cancel()
			if err == nil {
				ips = append(ips, got...)
			}
		}
		if d.servers.set(name, ips) {
			changed = true
		}
	}
	return changed
}

// applyServers hands the current servers to the firewall and the hosts file.
func (d *Daemon) applyServers(s *session) {
	c := d.snap.Load()
	s.fwMu.Lock()
	defer s.fwMu.Unlock()
	if s.stopping {
		return
	}
	if err := d.p.Configure(d.settings(c)); err != nil {
		d.logf("firewall settings: %v", err)
	}
	d.pinServers(d.servers.pins(c.VPNServers))
}

func (d *Daemon) serverLoop(s *session) {
	d.pinServers(d.servers.pins(d.snap.Load().VPNServers))
	for {
		if d.resolveServers(s.ctx, s) && s.ctx.Err() == nil {
			d.applyServers(s)
		}
		if !s.sleep(serverRefresh) {
			return
		}
	}
}
