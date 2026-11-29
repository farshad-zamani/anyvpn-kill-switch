// Package guard decides when to tell the user that a protected program is running
// while it has no Internet. The blocking itself is done by firewall filters.
package guard

import "time"

// Watcher remembers what the user has already been told. It is not safe for
// concurrent use.
type Watcher struct {
	Grace    time.Duration // how long protection must be missing before saying anything
	Cooldown time.Duration // how soon the same program may be mentioned again

	since time.Time            // protection has been missing since
	told  map[string]time.Time // last time a program was mentioned
	open  map[string]bool      // mentioned, and still running
}

// Update takes whether protected programs have Internet now and which of them are
// running. It returns the programs the user should be told about.
func (w *Watcher) Update(now time.Time, online bool, running []string) []string {
	if w.told == nil {
		w.told, w.open = map[string]time.Time{}, map[string]bool{}
	}
	if online {
		w.since = time.Time{}
		clear(w.open)
		return nil
	}
	if w.since.IsZero() {
		w.since = now
	}
	alive := map[string]bool{}
	for _, p := range running {
		alive[p] = true
	}
	for p := range w.open {
		if !alive[p] {
			delete(w.open, p) // closed: a new start is worth mentioning again
		}
	}
	if now.Sub(w.since) < w.Grace {
		return nil
	}
	var out []string
	for _, p := range running {
		if w.open[p] {
			continue
		}
		if at, ok := w.told[p]; ok && now.Sub(at) < w.Cooldown {
			continue
		}
		w.open[p], w.told[p] = true, now
		out = append(out, p)
	}
	return out
}
