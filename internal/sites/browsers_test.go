package sites

import (
	"errors"
	"slices"
	"testing"
)

type fakeRegistry struct {
	values map[string]string
	fail   bool
}

func (f *fakeRegistry) Read(key, name string) (string, bool) {
	v, ok := f.values[key+`\`+name]
	return v, ok
}

func (f *fakeRegistry) Write(s Setting) error {
	if f.fail {
		return errors.New("denied")
	}
	f.values[s.ID()] = s.Value()
	return nil
}

func (f *fakeRegistry) Delete(key, name string) error {
	if f.fail {
		return errors.New("denied")
	}
	delete(f.values, key+`\`+name)
	return nil
}

func TestBrowserSettings(t *testing.T) {
	chromeMode := `SOFTWARE\Policies\Google\Chrome\DnsOverHttpsMode`
	edgeClient := `SOFTWARE\Policies\Microsoft\Edge\BuiltInDnsClientEnabled`
	// the user's organisation already forces something in Chrome, and Edge
	// happens to hold our value already
	r := &fakeRegistry{values: map[string]string{chromeMode: "secure", edgeClient: "0"}}
	var added []string
	remember := func(id string) { added = append(added, id) }

	conflicts, err := Enforce(r, added, remember)
	if err != nil || !slices.Equal(conflicts, []string{"Chrome"}) {
		t.Fatal(conflicts, err)
	}
	if r.values[chromeMode] != "secure" || slices.Contains(added, chromeMode) || slices.Contains(added, edgeClient) {
		t.Fatal("touched a value that was not ours", added)
	}
	if len(added) != len(BrowserSettings)-2 || r.values[`SOFTWARE\Policies\BraveSoftware\Brave\DnsOverHttpsMode`] != "off" {
		t.Fatal(added)
	}

	// running again adds nothing
	n := len(added)
	if _, err := Enforce(r, added, remember); err != nil || len(added) != n {
		t.Fatal(err, len(added))
	}

	// a value changed later by someone else stays
	firefox := `SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS\Enabled`
	r.values[firefox] = "1"
	left, err := Release(r, added)
	if err != nil || len(left) != 0 {
		t.Fatal(left, err)
	}
	want := map[string]string{chromeMode: "secure", edgeClient: "0", firefox: "1"}
	if len(r.values) != len(want) {
		t.Fatal(r.values)
	}
	for k, v := range want {
		if r.values[k] != v {
			t.Fatal(k, r.values)
		}
	}
}

func TestBrowserSettingsRemovalCanBeRetried(t *testing.T) {
	r := &fakeRegistry{values: map[string]string{}}
	var added []string
	Enforce(r, added, func(id string) { added = append(added, id) })
	r.fail = true
	left, err := Release(r, added)
	if err == nil || !slices.Equal(left, added) {
		t.Fatal(left, err)
	}
	r.fail = false
	if left, err = Release(r, left); err != nil || len(left) != 0 || len(r.values) != 0 {
		t.Fatal(left, err, r.values)
	}
}
