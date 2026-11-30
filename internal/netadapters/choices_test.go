package netadapters

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	idOne = "{AAAAAAAA-0000-0000-0000-000000000001}"
	idTwo = "{AAAAAAAA-0000-0000-0000-000000000002}"
)

func TestChoicesAreKept(t *testing.T) {
	path := filepath.Join(t.TempDir(), "choices.json")
	if c := LoadChoices(path); len(c.Hidden)+len(c.Watch) != 0 {
		t.Fatal(c)
	}
	var c Choices
	c.SetHidden(idOne, true)
	c.SetHidden(strings.ToLower(idOne), true) // the same adapter once
	c.SetHidden("'; Remove-Item x", true)
	c.SetWatched(idTwo, "Wi-Fi", true)
	if err := c.Save(path); err != nil {
		t.Fatal(err)
	}
	got := LoadChoices(path)
	if len(got.Hidden) != 1 || !got.IsHidden(idOne) || got.IsHidden(idTwo) || !got.IsWatched(strings.ToLower(idTwo)) {
		t.Fatal(got)
	}
	got.SetHidden(idOne, false)
	got.SetWatched(idTwo, "", false)
	if len(got.Hidden)+len(got.Watch) != 0 {
		t.Fatal(got)
	}
	os.WriteFile(path, []byte("{broken"), 0o600)
	if c := LoadChoices(path); len(c.Hidden)+len(c.Watch) != 0 {
		t.Fatal(c)
	}
}

func TestWatcherSpeaksOfChangesOnly(t *testing.T) {
	var w Watcher
	watch := []Watched{{idOne, "Ethernet"}, {idTwo, "Wi-Fi"}}
	now := time.Unix(1000, 0)
	look := func(links string) []Notice {
		now = now.Add(3 * time.Second)
		notices, on := w.Check(watch, ParseLinks(links), now)
		if len(on) != strings.Count(links, "{") {
			t.Fatal("enabled", on, links)
		}
		return notices
	}
	expect := func(got []Notice, want ...Notice) {
		t.Helper()
		if !slices.Equal(got, want) {
			t.Fatalf("%v, want %v", got, want)
		}
	}
	off := idOne + "\t0\tEthernet\n"
	up := idOne + "\t1\tEthernet\n"

	expect(look(""))                             // disabled: silence
	expect(look(off), Notice{"Ethernet", false}) // enabled
	expect(look(off))                            // once
	expect(look(up))                             // connected moments later: already said
	now = now.Add(2 * time.Minute)
	expect(look(off))
	expect(look(up), Notice{"Ethernet", true}) // connected much later
	expect(look(off))
	expect(look(up)) // a connection that comes and goes is not repeated
	expect(look(""))
	expect(look(up), Notice{"Ethernet", true}) // disabled and enabled again

	// ticking again says it again; names come from Windows
	watch = nil
	if n, on := w.Check(watch, ParseLinks(up), now); len(n)+len(on) != 0 {
		t.Fatal(n, on)
	}
	watch = []Watched{{strings.ToLower(idOne), "Old name"}}
	expect(look(idOne+"\t1\tNew name\r\n"), Notice{"New name", true})
}
