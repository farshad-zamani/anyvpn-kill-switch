package sites

// The name resolution rule of Windows blocks every subdomain of a protected
// site, but a browser with its own encrypted DNS never asks Windows. While sites
// are listed, these machine wide browser policies keep browsers on the Windows
// resolver, so that one domain really covers all of its subdomains.

import (
	"slices"
	"strconv"
	"strings"
)

// Setting is one browser policy value under HKEY_LOCAL_MACHINE.
type Setting struct {
	Browser string
	Key     string
	Name    string
	Text    string // a string value; if empty, Number is written
	Number  uint32
}

// Value is what the setting holds, as text.
func (s Setting) Value() string {
	if s.Text != "" {
		return s.Text
	}
	return strconv.FormatUint(uint64(s.Number), 10)
}

// ID identifies the value a setting writes.
func (s Setting) ID() string { return s.Key + `\` + s.Name }

func chromium(browser, key string) []Setting {
	return []Setting{
		{Browser: browser, Key: key, Name: "DnsOverHttpsMode", Text: "off"},
		{Browser: browser, Key: key, Name: "BuiltInDnsClientEnabled", Number: 0},
	}
}

// BrowserSettings covers Chrome, Edge, Brave, Chromium and Firefox.
var BrowserSettings = slices.Concat(
	chromium("Chrome", `SOFTWARE\Policies\Google\Chrome`),
	chromium("Edge", `SOFTWARE\Policies\Microsoft\Edge`),
	chromium("Brave", `SOFTWARE\Policies\BraveSoftware\Brave`),
	chromium("Chromium", `SOFTWARE\Policies\Chromium`),
	[]Setting{
		{Browser: "Firefox", Key: `SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS`, Name: "Enabled", Number: 0},
		{Browser: "Firefox", Key: `SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS`, Name: "Locked", Number: 1},
	},
)

// Registry is the part of the Windows registry the settings live in.
type Registry interface {
	Read(key, name string) (value string, ok bool)
	Write(s Setting) error
	Delete(key, name string) error
}

// Enforce writes the settings that are not there yet. A value someone else has
// set is never touched; conflicts names the browsers where it differs from ours.
// added holds the IDs written earlier; remember is told a new ID before it is
// written, so that it can always be taken back.
func Enforce(r Registry, added []string, remember func(id string)) (conflicts []string, err error) {
	for _, s := range BrowserSettings {
		have, ok := r.Read(s.Key, s.Name)
		if ok {
			if have != s.Value() && !slices.Contains(conflicts, s.Browser) {
				conflicts = append(conflicts, s.Browser)
			}
			continue
		}
		if !slices.Contains(added, s.ID()) {
			remember(s.ID())
		}
		if e := r.Write(s); e != nil && err == nil {
			err = e
		}
	}
	return conflicts, err
}

// Release deletes the values that were added and still hold what was written.
// It returns the IDs that could not be removed.
func Release(r Registry, added []string) (left []string, err error) {
	for _, id := range added {
		i := slices.IndexFunc(BrowserSettings, func(s Setting) bool { return strings.EqualFold(s.ID(), id) })
		if i < 0 {
			continue
		}
		s := BrowserSettings[i]
		if have, ok := r.Read(s.Key, s.Name); !ok || have != s.Value() {
			continue // gone, or changed by someone else since: not ours any more
		}
		if e := r.Delete(s.Key, s.Name); e != nil {
			left = append(left, id)
			if err == nil {
				err = e
			}
		}
	}
	return left, err
}
