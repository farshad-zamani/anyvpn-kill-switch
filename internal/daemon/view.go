package daemon

// What the web window shows.

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"anyvpn/internal/config"
	"anyvpn/internal/engine"
	"anyvpn/internal/geo"
	"anyvpn/internal/history"
	"anyvpn/internal/policy"
)

// Colours of the header.
const (
	ColorGray = iota
	ColorGreen
	ColorYellow
	ColorRed
)

// Row statuses in the address list.
const (
	rowNow     = "Allowed now"
	rowAlways  = "Always allowed"
	rowNever   = "Never allowed"
	rowCountry = "Blocked country"
	rowFree    = "Allowed country"
	rowSeen    = "Used before"
)

// Row is one address or range of the list.
type Row struct {
	Key      string `json:"key"`
	Country  string `json:"country"`
	Provider string `json:"provider"`
	Status   string `json:"status"`
	Last     string `json:"last"`
}

// View is everything the window shows.
type View struct {
	Version   string     `json:"version"`
	System    string     `json:"system"`
	Color     int        `json:"color"`
	Headline  string     `json:"headline"`
	Detail    string     `json:"detail"`
	Approve   bool       `json:"approve"` // there is something to approve
	Country   string     `json:"country"` // of the current address
	Current   string     `json:"current"`
	Follow    string     `json:"follow"`
	Blocked   []string   `json:"blocked"` // countries
	Always    []string   `json:"always"`
	Rows      []Row      `json:"rows"`
	Info      []string   `json:"info"`
	Warning   string     `json:"warning"`
	Servers   []string   `json:"servers"` // VPN servers given by the user
	Found     []string   `json:"found"`   // servers reachable while blocked
	LockMode  string     `json:"lockMode"`
	Lock      string     `json:"lock"`
	Sites     []string   `json:"sites"`
	SitesOpen bool       `json:"sitesOpen"`
	Autostart bool       `json:"autostart"`
	Standby   bool       `json:"standby"` // protection is off
	Update    updateView `json:"update"`
	Location  string     `json:"location"` // location services: "on", "off" or "" (not known)
}

const maxRows = 120

func providerName(org string, asn uint32) string {
	switch {
	case org != "":
		return org
	case asn != 0:
		return fmt.Sprintf("AS%d", asn)
	}
	return ""
}

func countryText(cc string) string {
	if cc == "" {
		return ""
	}
	return geo.CountryName(cc)
}

// rows lists the accepted addresses and the user's standing rules.
func (d *Daemon) rows(s *session, cfg *config.Config) []Row {
	rules := cfg.Rules()
	covered := map[netip.Prefix]bool{}
	status := func(ip netip.Addr, cc string) string {
		loc := s.eng.Locate(ip)
		if loc.Country == "" && loc.Live == "" {
			loc.Country = cc
		}
		for _, p := range rules.BlockRanges {
			if p.Contains(ip) {
				covered[p] = true
				return rowNever
			}
		}
		if _, bad := rules.Forbidden(ip, loc); bad {
			return rowCountry
		}
		for _, p := range rules.TrustRanges {
			if p.Contains(ip) {
				covered[p] = true
				return rowAlways
			}
		}
		if rules.CountryAllowed(loc) {
			return rowFree
		}
		if s.eng.Approved(ip) {
			return rowNow
		}
		return rowSeen
	}
	out := []Row{}
	var seen []history.Entry
	if d.hist != nil {
		seen = d.hist.List()
	}
	for _, e := range seen {
		out = append(out, Row{
			Key:      e.IP.String(),
			Country:  countryText(e.Country),
			Provider: providerName(e.Org, e.ASN),
			Status:   status(e.IP, e.Country),
			Last:     e.Last.Local().Format("Jan 2 15:04"),
		})
	}
	// rules that no listed address shows yet come first
	var standing []Row
	add := func(list []netip.Prefix, st string) {
		for _, p := range list {
			if covered[p] {
				continue
			}
			key := p.String()
			if p.IsSingleIP() {
				key = p.Addr().String()
				if slices.ContainsFunc(seen, func(e history.Entry) bool { return e.IP == p.Addr() }) {
					continue
				}
			}
			loc := s.eng.Locate(p.Addr())
			standing = append(standing, Row{Key: key, Country: countryText(loc.Effective()), Provider: providerName(loc.Org, loc.ASN), Status: st})
		}
	}
	add(rules.TrustRanges, rowAlways)
	add(rules.BlockRanges, rowNever)
	out = append(standing, out...)
	if len(out) > maxRows {
		out = out[:maxRows]
	}
	return out
}

// copyOf returns a list that is never null in JSON.
func copyOf(s []string) []string { return append([]string{}, s...) }

// View collects what the window shows. It must not wait for opMu: the window
// keeps asking while a check or an approval is in progress.
func (d *Daemon) View() View {
	cfg := d.snap.Load()
	s := d.cur.Load()
	snap := s.eng.Snapshot()
	u := View{
		Version:   d.version,
		System:    d.p.Name(),
		Follow:    string(cfg.Follow),
		Blocked:   copyOf(cfg.BlockCountry),
		Always:    copyOf(cfg.AllowCountry),
		Servers:   copyOf(cfg.VPNServers),
		Found:     []string{},
		LockMode:  cfg.LockAdapter,
		Sites:     copyOf(cfg.Sites),
		SitesOpen: d.sitesAllowed(),
		Approve:   s.on && snap.State != engine.Armed,
		Autostart: cfg.Autostart,
		Standby:   !s.on,
		Update:    d.upd.view(),
	}
	if l, ok := d.p.(LocationReporter); ok {
		u.Location = l.Location()
	}
	if snap.IP.IsValid() {
		u.Current = snap.IP.String()
		u.Country = snap.Location.Effective()
	}
	where := u.Current
	if u.Country != "" {
		where += "  ·  " + countryText(u.Country)
	}
	if p := providerName(snap.Location.Org, snap.Location.ASN); p != "" {
		where += "  ·  " + p
	}
	switch {
	case !s.on:
		u.Color, u.Headline, u.Detail = ColorGray, "Protection is off", "The Internet is open and nothing is watched."
		if len(cfg.Sites) > 0 {
			u.Detail = "The Internet is open and nothing is watched. Protected sites are blocked."
		}
	case snap.State == engine.Armed:
		u.Color, u.Headline, u.Detail = ColorGreen, "Protected", where
	case snap.State == engine.Paused:
		u.Color, u.Headline, u.Detail = ColorYellow, "Paused while checking", snap.Reason
	case snap.State == engine.Blocked:
		u.Color, u.Headline, u.Detail = ColorRed, "Internet blocked", snap.Reason
		if snap.AutoResume {
			u.Headline = "Internet blocked (reconnects by itself)"
		}
	case snap.Closed:
		u.Color, u.Headline, u.Detail = ColorRed, "Internet closed", snap.Reason
	default:
		u.Color, u.Headline, u.Detail = ColorGray, "Starting", "Reading your address…"
	}
	u.Rows = d.rows(s, cfg)

	u.Info = []string{}
	if s.on {
		for _, a := range d.p.Servers() {
			u.Found = append(u.Found, a.String())
		}
		u.Lock = d.p.LockStatus()
		if s.tripOn {
			up, total := 0, 0
			for _, t := range s.trip.Status() {
				total++
				if t.Up {
					up++
				}
			}
			u.Info = append(u.Info, fmt.Sprintf("Tripwire %d/%d", up, total))
		}
		if len(s.stun) > 0 {
			if s.udp.healthy() {
				u.Info = append(u.Info, "UDP check ok")
			} else {
				u.Info = append(u.Info, "UDP check not answering")
			}
		}
		if strings.HasPrefix(u.Lock, "ON") {
			u.Info = append(u.Info, "Adapter lock on")
		} else {
			u.Info = append(u.Info, "Adapter lock off")
		}
	}
	if snap.IPv6Held {
		u.Info = append(u.Info, "IPv6 blocked until its accepted address is back")
	}
	// the follow setting is no longer in the window: say when it accepts more
	switch cfg.Follow {
	case policy.FollowCountry:
		u.Info = append(u.Info, "Also accepts: same country (follow)")
	case policy.FollowNetwork:
		u.Info = append(u.Info, "Also accepts: same country + provider (follow)")
	}
	if len(cfg.Sites) > 0 {
		u.Info = append(u.Info, fmt.Sprintf("Protected sites: %d, %s", len(cfg.Sites), d.sitesState()))
	}
	switch {
	case d.sites.lastProblem() != "":
		u.Warning = "Protected sites: " + d.sites.lastProblem()
	case len(d.warns) > 0:
		u.Warning = d.warns[0]
	case s.on && s.trapped.Load():
		u.Warning = "Your VPN on this computer cannot reconnect while blocked. Add its server under “VPN servers”."
	}
	return u
}

// UI is View as JSON.
func (d *Daemon) UI() string {
	b, err := json.Marshal(d.View())
	if err != nil {
		return "{}"
	}
	return string(b)
}
