package netadapters

// What the user decided about single adapters: hidden from the list, and watched,
// so that the program speaks up while one of them is not disabled.

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"time"
)

// Watched is an adapter the user wants to be told about.
type Watched struct {
	ID   string `json:"id"`
	Name string `json:"name"` // when it was ticked; Windows may rename adapters
}

// Choices is the content of the file of choices.
type Choices struct {
	Hidden []string  `json:"hidden,omitempty"`
	Watch  []Watched `json:"watch,omitempty"`
}

// LoadChoices reads path. A missing or damaged file is no choices at all.
func LoadChoices(path string) Choices {
	var c Choices
	b, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(b, &c) != nil {
		return Choices{}
	}
	c.Hidden = slices.DeleteFunc(c.Hidden, func(id string) bool { return !ValidID(id) })
	c.Watch = slices.DeleteFunc(c.Watch, func(w Watched) bool { return !ValidID(w.ID) })
	return c
}

// Save writes beside path and renames, so a reader never sees half a file.
func (c Choices) Save(path string) error {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(path+".tmp", b, 0o600); err != nil {
		return err
	}
	return os.Rename(path+".tmp", path)
}

// IsHidden reports whether the adapter is hidden from the list.
func (c Choices) IsHidden(id string) bool {
	return slices.ContainsFunc(c.Hidden, func(x string) bool { return strings.EqualFold(x, id) })
}

// IsWatched reports whether the user wants to be told about the adapter.
func (c Choices) IsWatched(id string) bool {
	return slices.ContainsFunc(c.Watch, func(w Watched) bool { return strings.EqualFold(w.ID, id) })
}

// SetHidden hides the adapter or shows it again.
func (c *Choices) SetHidden(id string, on bool) {
	c.Hidden = slices.DeleteFunc(c.Hidden, func(x string) bool { return strings.EqualFold(x, id) })
	if on && ValidID(id) {
		c.Hidden = append(c.Hidden, id)
	}
}

// SetWatched starts or stops watching the adapter.
func (c *Choices) SetWatched(id, name string, on bool) {
	c.Watch = slices.DeleteFunc(c.Watch, func(w Watched) bool { return strings.EqualFold(w.ID, id) })
	if on && ValidID(id) {
		c.Watch = append(c.Watch, Watched{id, name})
	}
}

// Link is what a quick look at Windows says about an adapter that is not
// disabled. An adapter without one is disabled or not there.
type Link struct {
	Name      string
	Connected bool
}

// ParseLinks reads lines of {GUID}, 1 if connected, name, separated by tabs.
// The keys are the GUIDs in upper case.
func ParseLinks(text string) map[string]Link {
	links := map[string]Link{}
	for _, line := range strings.Split(text, "\n") {
		f := strings.SplitN(strings.TrimRight(line, "\r"), "\t", 3)
		if len(f) == 3 && ValidID(f[0]) {
			links[strings.ToUpper(f[0])] = Link{f[2], f[1] == "1"}
		}
	}
	return links
}

// Notice is something to tell the user.
type Notice struct {
	Name      string
	Connected bool
}

// again is how soon a connection that comes and goes is spoken of again.
const again = time.Minute

type watchState struct {
	on, connected bool
	told          time.Time
}

// Watcher remembers what it saw, to speak only of changes.
type Watcher struct{ seen map[string]watchState }

// Check looks at the watched adapters. It returns those to tell the user about:
// found not disabled for the first time, enabled again, or newly connected. on
// holds the names of all watched adapters that are not disabled right now.
func (w *Watcher) Check(watch []Watched, links map[string]Link, now time.Time) (notices []Notice, on []string) {
	next := map[string]watchState{}
	for _, x := range watch {
		key := strings.ToUpper(x.ID)
		before := w.seen[key]
		link, enabled := links[key]
		state := watchState{on: enabled, connected: enabled && link.Connected, told: before.told}
		if enabled {
			name := link.Name
			if name == "" {
				name = x.Name
			}
			on = append(on, name)
			if !before.on || (state.connected && !before.connected && now.Sub(before.told) >= again) {
				notices = append(notices, Notice{name, state.connected})
				state.told = now
			}
		}
		next[key] = state
	}
	// an adapter that is no longer watched starts afresh when ticked again
	w.seen = next
	return notices, on
}
