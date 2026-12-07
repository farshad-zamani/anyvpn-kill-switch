package main

// What the window needs from the protection program, and the commands it sends.

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"

	"anyvpn/internal/config"
	"anyvpn/internal/engine"
	"anyvpn/internal/geo"
	"anyvpn/internal/history"
)

// Colours of the header, also the tray icon index.
const (
	colorGray = iota
	colorGreen
	colorYellow
	colorRed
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

type uiRow struct {
	Key      string `json:"k"`
	Country  string `json:"c"`
	Provider string `json:"p"`
	Status   string `json:"s"`
	Last     string `json:"l"`
}

type uiState struct {
	Version  string   `json:"version"`
	Color    int      `json:"color"`
	Headline string   `json:"headline"`
	Detail   string   `json:"detail"`
	Approve  bool     `json:"approve"` // there is something to approve
	Country  string   `json:"country"` // of the current address
	Current  string   `json:"current"`
	Follow   string   `json:"follow"`
	Blocked  []string `json:"blocked"`
	Rows     []uiRow  `json:"rows"`
	Info     string   `json:"info"`
	Warning  string   `json:"warning"`
	Allowed  []string `json:"allowed"`
	Update   uiUpdate `json:"update"`

	Standby   bool     `json:"standby"` // protection is off, the program waits in the tray
	Always    []string `json:"always"`  // always allowed countries
	Guard     []string `json:"guard"`   // programs online only while protected
	Missing   []string `json:"missing"` // of those, the ones that were not found
	Sites     []string `json:"sites"`   // domains open only while protected
	Autostart bool     `json:"autostart"`
	Unsafe    bool     `json:"unsafe"` // not installed in a protected folder
}

const maxRows = 120 // the answer must fit into one pipe message

// followText tells about the follow setting of anyvpn.ini, which is no longer
// in the window, when it accepts more than the accepted addresses themselves.
func followText(follow string) string {
	switch follow {
	case "country":
		return "Also accepts: same country (follow)"
	case "network":
		return "Also accepts: same country + provider (follow)"
	}
	return ""
}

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
func (d *daemon) rows(cfg *config.Config) []uiRow {
	rules := cfg.Rules()
	covered := map[netip.Prefix]bool{}
	status := func(ip netip.Addr, cc string) string {
		loc := d.eng.Locate(ip)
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
		if d.eng.Approved(ip) {
			return rowNow
		}
		return rowSeen
	}
	var out []uiRow
	var seen []history.Entry
	if d.hist != nil {
		seen = d.hist.List()
	}
	for _, e := range seen {
		out = append(out, uiRow{
			Key:      e.IP.String(),
			Country:  countryText(e.Country),
			Provider: providerName(e.Org, e.ASN),
			Status:   status(e.IP, e.Country),
			Last:     e.Last.Local().Format("Jan 2 15:04"),
		})
	}
	// rules that no listed address shows yet come first
	var standing []uiRow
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
			loc := d.eng.Locate(p.Addr())
			standing = append(standing, uiRow{Key: key, Country: countryText(loc.Effective()), Provider: providerName(loc.Org, loc.ASN), Status: st})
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

// uiSnapshot answers the window. It must not wait for opMu: the window keeps
// asking while a check or an approval is in progress.
func (d *daemon) uiSnapshot() string {
	cfg := d.snap.Load()
	s := d.eng.Snapshot()
	u := uiState{
		Version: version,
		Follow:  string(cfg.Follow),
		Blocked: slices.Clone(cfg.BlockCountry),
		Allowed: slices.Clone(cfg.Allow),
		Approve: s.State != engine.Armed,
		Update:  d.upd.view(),

		Standby:   d.standby,
		Always:    slices.Clone(cfg.AllowCountry),
		Guard:     slices.Clone(cfg.Guard),
		Sites:     slices.Clone(cfg.Sites),
		Autostart: d.autostart.Load(),
		Unsafe:    !protectedFolder(d.exe),
	}
	for _, g := range cfg.Guard {
		if !fileExists(g) {
			u.Missing = append(u.Missing, g)
		}
	}
	if s.IP.IsValid() {
		u.Current = s.IP.String()
		u.Country = s.Location.Effective()
	}
	where := u.Current
	if u.Country != "" {
		where += "  ·  " + countryText(u.Country)
	}
	if p := providerName(s.Location.Org, s.Location.ASN); p != "" {
		where += "  ·  " + p
	}
	switch {
	case d.standby:
		u.Color, u.Headline, u.Detail = colorGray, "Protection is off", "The Internet is open and nothing is watched."
		if len(cfg.Guard) > 0 {
			u.Detail = "The Internet is open and nothing is watched. Protected programs have no Internet."
		}
		if len(cfg.Sites) > 0 {
			u.Detail = "The Internet is open and nothing is watched. Protected programs and sites are blocked."
		}
		u.Approve = false
	case s.State == engine.Armed:
		u.Color, u.Headline, u.Detail = colorGreen, "Protected", where
	case s.State == engine.Paused:
		u.Color, u.Headline, u.Detail = colorYellow, "Paused while checking", s.Reason
	case s.State == engine.Blocked:
		u.Color, u.Headline, u.Detail = colorRed, "Internet blocked", s.Reason
		if s.AutoResume {
			u.Headline = "Internet blocked (reconnects by itself)"
		}
	case s.Closed:
		u.Color, u.Headline, u.Detail = colorRed, "Internet closed", s.Reason
	default:
		u.Color, u.Headline, u.Detail = colorGray, "Starting", "Reading your address…"
	}
	u.Rows = d.rows(cfg)

	var info []string
	if d.tripOn {
		up, total := 0, 0
		for _, t := range d.trip.Status() {
			total++
			if t.Up {
				up++
			}
		}
		info = append(info, fmt.Sprintf("Tripwire %d/%d", up, total))
	}
	if len(d.stun) > 0 {
		if d.udp.healthy() {
			info = append(info, "UDP check ok")
		} else {
			info = append(info, "UDP check not answering")
		}
	}
	if !d.standby {
		if strings.HasPrefix(d.fw.LockStatus(), "ON") {
			info = append(info, "Adapter lock on")
		} else {
			info = append(info, "Adapter lock off")
		}
	}
	if s.IPv6Held {
		info = append(info, "IPv6 blocked until its accepted address is back")
	}
	if f := followText(string(cfg.Follow)); f != "" {
		info = append(info, f)
	}
	if len(cfg.Guard) > 0 {
		state := "no Internet"
		if d.guardedOnline() {
			state = "online"
		}
		info = append(info, fmt.Sprintf("Protected programs: %d, %s", len(cfg.Guard), state))
	}
	if len(cfg.Sites) > 0 {
		state := "blocked"
		if d.guardedOnline() {
			state = "open"
		}
		info = append(info, fmt.Sprintf("Protected sites: %d, %s", len(cfg.Sites), state))
	}
	u.Info = strings.Join(info, "   |   ")
	switch {
	case len(u.Missing) > 0:
		u.Warning = "Protected program not found, so not blocked: " + filepath.Base(u.Missing[0]) +
			". Press “Add programs” and choose its new location."
	case d.sites.blocker.lastProblem() != "":
		u.Warning = "Protected sites: " + d.sites.blocker.lastProblem()
	case len(d.warns) > 0:
		u.Warning = d.warns[0]
	case d.trapped.Load():
		u.Warning = "Your VPN on this PC cannot reconnect while blocked. Allow it with the “VPN program” button."
	}
	if on := d.watched.Load(); u.Warning == "" && on != nil && len(*on) > 0 {
		u.Warning = "Enabled, although you watch it: " + strings.Join(*on, ", ") + ". Disable it under “Network adapters”."
	}
	b, err := json.Marshal(u)
	if err != nil {
		return "{}"
	}
	return string(b)
}

// historyCmd keeps, bans or forgets an address or range of the list.
func (d *daemon) historyCmd(arg string) (string, error) {
	verb, key, _ := strings.Cut(strings.TrimSpace(arg), " ")
	p, err := config.ParseRange(key)
	if err != nil {
		return "", err
	}
	single := p.IsSingleIP()
	addr := p.Addr()
	// IPv6 temporary addresses rotate inside their /64
	if single && addr.Is6() {
		p, _ = addr.Prefix(64)
	}
	same := func(x netip.Prefix) bool { return x == p || (single && x == netip.PrefixFrom(addr, addr.BitLen())) }
	drop := func(c *config.Config) {
		c.TrustRanges = slices.DeleteFunc(c.TrustRanges, same)
		c.BlockRanges = slices.DeleteFunc(c.BlockRanges, same)
	}
	switch verb {
	case "allow":
		if single {
			if reason, bad := d.eng.Forbidden(addr); bad && !slices.ContainsFunc(d.cfg.BlockRanges, same) {
				return "", errors.New("refused: " + reason + ". Remove that rule first")
			}
		}
		err = d.change(func(c *config.Config) {
			drop(c)
			c.TrustRanges = append(c.TrustRanges, p)
		})
	case "block":
		err = d.change(func(c *config.Config) {
			drop(c)
			c.BlockRanges = append(c.BlockRanges, p)
		})
	case "remove":
		err = d.change(drop)
		if single && err == nil {
			if d.hist != nil {
				d.hist.Remove(addr)
			}
			d.eng.Revoke(addr)
			if d.standby {
				d.forgetRemembered(addr)
			}
		}
	default:
		return "", errors.New("use: history allow|block|remove <address or range>")
	}
	if err != nil {
		return "", err
	}
	return d.policyText(), nil
}
