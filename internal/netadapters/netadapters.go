// Package netadapters lists the network adapters that Windows shows in
// Settings > Network & internet > Advanced network settings, finds where the
// Internet comes in, and changes them: enable, disable, and which one Windows
// prefers.
//
// It asks Windows' own NetAdapter and NetTCPIP commands, so that the list and
// every change are exactly those of the Settings page. The commands are passed
// to a runner, so that everything else can be tested without touching adapters.
package netadapters

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

// States of an adapter.
const (
	Connected    = "Connected"
	NotConnected = "Not connected"
	Disabled     = "Disabled"
	NotPresent   = "Not present"
)

// PreferMetric is the interface metric of the adapter the user prefers. It is
// below what Windows gives adapters by itself (15 and more) and above what VPN
// programs give their tunnels (5 and less).
const PreferMetric = 10

// Metric is the interface metric of one address family.
type Metric struct {
	Value int  `json:"value"`
	Auto  bool `json:"auto"` // Windows chooses it
}

// Adapter is one network adapter.
type Adapter struct {
	ID       string // interface GUID
	Name     string
	Device   string
	Index    int
	State    string
	Hardware bool
	Tunnel   bool // a VPN tunnel adapter on this computer

	Gateway   bool // connected and leading to the Internet
	Source    bool // the Internet comes in here now
	VPN       bool // the tunnel the traffic goes through now
	Preferred bool // the user asked Windows to prefer it

	Metric4, Metric6 *Metric // nil: the family is not used on it

	total int  // route and interface metric of the default route
	split bool // has routes covering the whole Internet in halves
}

// Internet says what the adapter has to do with the Internet connection.
func (a Adapter) Internet(vpnInUse bool) string {
	var s string
	switch {
	case a.Source && vpnInUse:
		s = "In use (carries the VPN)"
	case a.Source:
		s = "In use"
	case a.VPN:
		s = "VPN tunnel"
	case a.Gateway && !a.Tunnel:
		s = "Available"
	}
	if a.Preferred {
		if s != "" {
			s += ", "
		}
		s += "preferred"
	}
	return s
}

const prologue = `$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue';` +
	`[Console]::OutputEncoding=New-Object Text.UTF8Encoding($false);`

// Every script reports a failure as plain text, not as PowerShell's error record.
func guarded(body string) string {
	return prologue + `try{` + body + `}catch{[Console]::Out.Write($_.Exception.Message);exit 1}`
}

// ListScript prints the adapters, their default routes and metrics as JSON.
func ListScript() string {
	return guarded(`$a=@(Get-NetAdapter|ForEach-Object{[ordered]@{id=[string]$_.InterfaceGuid;name=[string]$_.Name;` +
		`device=[string]$_.InterfaceDescription;index=[int]$_.ifIndex;status=[string]$_.Status;admin=[int]$_.InterfaceAdminStatus;` +
		`media=[int]$_.MediaConnectState;type=[int]$_.InterfaceType;hardware=[bool]$_.HardwareInterface}});` +
		`$r=@(Get-NetRoute -DestinationPrefix '0.0.0.0/0','0.0.0.0/1','::/0','::/1','2000::/3' -ErrorAction SilentlyContinue|` +
		`ForEach-Object{[ordered]@{index=[int]$_.ifIndex;prefix=[string]$_.DestinationPrefix;metric=[int]$_.RouteMetric}});` +
		`$m=@(Get-NetIPInterface -ErrorAction SilentlyContinue|ForEach-Object{[ordered]@{index=[int]$_.ifIndex;` +
		`v6=([string]$_.AddressFamily -eq 'IPv6');metric=[int]$_.InterfaceMetric;auto=([string]$_.AutomaticMetric -eq 'Enabled')}});` +
		`ConvertTo-Json -Compress -Depth 3 -InputObject ([ordered]@{adapters=$a;routes=$r;interfaces=$m})`)
}

type listing struct {
	Adapters []struct {
		ID       string `json:"id"`
		Name     string `json:"name"`
		Device   string `json:"device"`
		Index    int    `json:"index"`
		Status   string `json:"status"`
		Admin    int    `json:"admin"`
		Media    int    `json:"media"`
		Type     int    `json:"type"`
		Hardware bool   `json:"hardware"`
	} `json:"adapters"`
	Routes []struct {
		Index  int    `json:"index"`
		Prefix string `json:"prefix"`
		Metric int    `json:"metric"`
	} `json:"routes"`
	Interfaces []struct {
		Index  int  `json:"index"`
		V6     bool `json:"v6"`
		Metric int  `json:"metric"`
		Auto   bool `json:"auto"`
	} `json:"interfaces"`
}

var guid = regexp.MustCompile(`^\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}$`)

// ValidID reports whether id is an interface GUID; nothing else ever reaches a script.
func ValidID(id string) bool { return guid.MatchString(id) }

// Parse reads the output of ListScript. The adapters in use come first.
func Parse(out []byte) ([]Adapter, error) {
	out = []byte(strings.TrimPrefix(strings.TrimSpace(string(out)), "\ufeff"))
	var l listing
	if err := json.Unmarshal(out, &l); err != nil {
		return nil, fmt.Errorf("the list of adapters could not be read: %w", err)
	}
	const tunnelType, virtualType = 131, 53
	var list []Adapter
	for _, x := range l.Adapters {
		if !ValidID(x.ID) {
			continue
		}
		a := Adapter{ID: x.ID, Name: x.Name, Device: x.Device, Index: x.Index, Hardware: x.Hardware,
			Tunnel: !x.Hardware && (x.Type == virtualType || x.Type == tunnelType)}
		switch {
		case x.Status == "Not Present":
			a.State = NotPresent
		case x.Admin == 2 || x.Status == "Disabled":
			a.State = Disabled
		case x.Media == 1:
			a.State = Connected
		default:
			a.State = NotConnected
		}
		var if4, if6 int
		for _, m := range l.Interfaces {
			if m.Index != a.Index {
				continue
			}
			v := &Metric{m.Metric, m.Auto}
			if m.V6 {
				a.Metric6, if6 = v, m.Metric
			} else {
				a.Metric4, if4 = v, m.Metric
			}
		}
		// IPv4 decides; IPv6 only where there is no IPv4 route
		best4, best6 := -1, -1
		for _, r := range l.Routes {
			if r.Index != a.Index || a.State != Connected {
				continue
			}
			v6 := strings.Contains(r.Prefix, ":")
			if !strings.HasSuffix(r.Prefix, "/0") {
				a.split = true
			}
			best, total := &best4, r.Metric+if4
			if v6 {
				best, total = &best6, r.Metric+if6
			}
			if *best < 0 || total < *best {
				*best = total
			}
		}
		switch {
		case best4 >= 0:
			a.Gateway, a.total = true, best4
		case best6 >= 0:
			a.Gateway, a.total = true, best6+100000
		}
		list = append(list, a)
	}
	mark(list)
	return list, nil
}

// mark finds where the Internet comes in and which tunnel carries it.
func mark(list []Adapter) {
	source, vpn := -1, -1
	for i, a := range list {
		if a.Gateway && !a.Tunnel && (source < 0 || a.total < list[source].total) {
			source = i
		}
	}
	for i, a := range list {
		if !a.Gateway || !a.Tunnel {
			continue
		}
		// halves of the Internet win over any default route
		wins := a.split || source < 0 || a.total < list[source].total
		if wins && (vpn < 0 || (a.split && !list[vpn].split) || (a.split == list[vpn].split && a.total < list[vpn].total)) {
			vpn = i
		}
	}
	if source >= 0 {
		list[source].Source = true
	}
	if vpn >= 0 {
		list[vpn].VPN = true
	}
}

func rank(a Adapter) int {
	switch {
	case a.Source:
		return 0
	case a.VPN:
		return 1
	case a.Gateway:
		return 2
	case a.Hardware:
		return 3
	case a.State == Connected:
		return 4
	case a.State == Disabled:
		return 5
	}
	return 6
}

// natural compares names with their numbers as numbers: "2" before "10".
func natural(a, b string) int {
	for a != "" && b != "" {
		x, y := rune(a[0]), rune(b[0])
		if unicode.IsDigit(x) && unicode.IsDigit(y) {
			i, j := digits(a), digits(b)
			n, m := strings.TrimLeft(a[:i], "0"), strings.TrimLeft(b[:j], "0")
			if c := cmp.Or(cmp.Compare(len(n), len(m)), strings.Compare(n, m)); c != 0 {
				return c
			}
			a, b = a[i:], b[j:]
			continue
		}
		if c := cmp.Compare(unicode.ToLower(x), unicode.ToLower(y)); c != 0 {
			return c
		}
		a, b = a[1:], b[1:]
	}
	return cmp.Compare(len(a), len(b))
}

func digits(s string) int {
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	return i
}

// Sort puts the adapters that matter first.
func Sort(list []Adapter) {
	slices.SortStableFunc(list, func(a, b Adapter) int {
		return cmp.Or(cmp.Compare(rank(a), rank(b)), natural(a.Name, b.Name))
	})
}

// VPNInUse reports whether the traffic goes through a tunnel on this computer.
func VPNInUse(list []Adapter) bool {
	return slices.ContainsFunc(list, func(a Adapter) bool { return a.VPN })
}

// Find returns the adapter with this GUID.
func Find(list []Adapter, id string) (Adapter, bool) {
	i := slices.IndexFunc(list, func(a Adapter) bool { return strings.EqualFold(a.ID, id) })
	if i < 0 {
		return Adapter{}, false
	}
	return list[i], true
}

// Saved is what the preferred adapter had before, so that it can be given back.
type Saved struct {
	ID      string  `json:"id"`
	Name    string  `json:"name"`
	Metric4 *Metric `json:"metric4,omitempty"`
	Metric6 *Metric `json:"metric6,omitempty"`
}

// Manager reads and changes the adapters.
type Manager struct {
	// Run executes a PowerShell script and returns what it printed. On failure
	// the error says why.
	Run func(ctx context.Context, script string) ([]byte, error)
	// State is the file that remembers the preferred adapter.
	State string
}

// Preference returns the adapter the user prefers, or nil.
func (m Manager) Preference() *Saved {
	b, err := os.ReadFile(m.State)
	if err != nil {
		return nil
	}
	var s Saved
	if json.Unmarshal(b, &s) != nil || !ValidID(s.ID) {
		return nil
	}
	return &s
}

// List returns the adapters, those in use first.
func (m Manager) List(ctx context.Context) ([]Adapter, error) {
	out, err := m.Run(ctx, ListScript())
	if err != nil {
		return nil, err
	}
	list, err := Parse(out)
	if err != nil {
		return nil, err
	}
	if p := m.Preference(); p != nil {
		for i := range list {
			list[i].Preferred = strings.EqualFold(list[i].ID, p.ID)
		}
	}
	Sort(list)
	return list, nil
}

func (m Manager) toggle(ctx context.Context, id, verb string) error {
	if !ValidID(id) {
		return errors.New("not an adapter")
	}
	_, err := m.Run(ctx, guarded(`$a=Get-NetAdapter|Where-Object{[string]$_.InterfaceGuid -eq '`+id+`'};`+
		`if(-not $a){throw 'The adapter is not there any more.'};$a|`+verb+`-NetAdapter -Confirm:$false`))
	return err
}

// Enable turns the adapter on, as the button in Windows Settings does.
func (m Manager) Enable(ctx context.Context, id string) error { return m.toggle(ctx, id, "Enable") }

// Disable turns the adapter off.
func (m Manager) Disable(ctx context.Context, id string) error { return m.toggle(ctx, id, "Disable") }

// metricScript sets the metrics of an adapter, now and for after a restart. It
// prints "temporary" if only the change for now could be made.
func metricScript(index int, m4, m6 *Metric) string {
	body := `$kept=$true;`
	for _, f := range []struct {
		family string
		m      *Metric
	}{{"IPv4", m4}, {"IPv6", m6}} {
		if f.m == nil {
			continue
		}
		set := `-AutomaticMetric Enabled`
		if !f.m.Auto {
			set = fmt.Sprintf(`-AutomaticMetric Disabled -InterfaceMetric %d`, f.m.Value)
		}
		body += fmt.Sprintf(`$p=@{InterfaceIndex=%d;AddressFamily='%s'};Set-NetIPInterface @p %s;`, index, f.family, set)
		body += `try{Set-NetIPInterface @p -PolicyStore PersistentStore ` + set + `}catch{$kept=$false};`
	}
	return guarded(body + `if(-not $kept){[Console]::Out.Write('temporary')}`)
}

func (m Manager) setMetric(ctx context.Context, a Adapter, m4, m6 *Metric) (temporary bool, err error) {
	if a.Metric4 == nil {
		m4 = nil
	}
	if a.Metric6 == nil {
		m6 = nil
	}
	if m4 == nil && m6 == nil {
		return false, fmt.Errorf("%s takes no part in the Internet protocol right now", a.Name)
	}
	out, err := m.Run(ctx, metricScript(a.Index, m4, m6))
	return strings.Contains(string(out), "temporary"), err
}

// Automatic gives the preferred adapter back what it had, so that Windows chooses
// the order again.
func (m Manager) Automatic(ctx context.Context) error {
	p := m.Preference()
	if p == nil {
		os.Remove(m.State)
		return nil
	}
	list, err := m.List(ctx)
	if err != nil {
		return err
	}
	// an adapter that is gone or disabled has nothing to give back now
	if a, ok := Find(list, p.ID); ok && (a.Metric4 != nil || a.Metric6 != nil) {
		back := func(old *Metric) *Metric {
			if old == nil {
				return &Metric{Auto: true}
			}
			return old
		}
		if _, err := m.setMetric(ctx, a, back(p.Metric4), back(p.Metric6)); err != nil {
			return err
		}
	} else if ok {
		return fmt.Errorf("enable %s first, so that its priority can be given back", a.Name)
	}
	return os.Remove(m.State)
}

// Prefer makes Windows take the Internet from this adapter when it can. It
// returns a note for the user. A VPN stays on top: if the change would send the
// traffic around the VPN tunnel, it is undone.
func (m Manager) Prefer(ctx context.Context, id string) (string, error) {
	if !ValidID(id) {
		return "", errors.New("not an adapter")
	}
	list, err := m.List(ctx)
	if err != nil {
		return "", err
	}
	a, ok := Find(list, id)
	switch {
	case !ok:
		return "", errors.New("the adapter is not there any more")
	case a.Tunnel:
		return "", errors.New("choose the connection your Internet comes from, not the VPN tunnel")
	case a.State == Disabled || a.State == NotPresent:
		return "", fmt.Errorf("%s is disabled; enable it first", a.Name)
	}
	if p := m.Preference(); p != nil {
		if strings.EqualFold(p.ID, id) {
			return a.Name + " is preferred already.", nil
		}
		if err := m.Automatic(ctx); err != nil {
			return "", err
		}
		if list, err = m.List(ctx); err != nil {
			return "", err
		}
		if a, ok = Find(list, id); !ok {
			return "", errors.New("the adapter is not there any more")
		}
	}
	vpnBefore := VPNInUse(list)

	// remembered first, so that it can always be given back
	b, err := json.Marshal(Saved{ID: a.ID, Name: a.Name, Metric4: a.Metric4, Metric6: a.Metric6})
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(m.State, b, 0o600); err != nil {
		return "", err
	}
	want := &Metric{Value: PreferMetric}
	temporary, err := m.setMetric(ctx, a, want, want)
	if err != nil {
		m.Automatic(ctx)
		return "", err
	}
	after, err := m.List(ctx)
	if err != nil {
		return "", err
	}
	if vpnBefore && !VPNInUse(after) {
		if err := m.Automatic(ctx); err != nil {
			return "", err
		}
		return "", errors.New("your VPN would have been bypassed, so the change was undone")
	}
	note := "Windows now prefers " + a.Name + "."
	now, _ := Find(after, id)
	switch {
	case now.State != Connected:
		note = a.Name + " is preferred and will be used once it is connected."
	case !now.Gateway:
		note = a.Name + " is preferred, but it does not lead to the Internet right now."
	case !now.Source:
		for _, other := range after {
			if other.Source {
				note = "Windows still uses " + other.Name + ": it has a higher priority that was set by hand."
			}
		}
	}
	if temporary {
		note += " The choice lasts until Windows restarts."
	}
	return note, nil
}
