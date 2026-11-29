package guard

import (
	"slices"
	"testing"
	"time"
)

func TestWatcher(t *testing.T) {
	w := Watcher{Grace: 3 * time.Second, Cooldown: time.Minute}
	at := time.Unix(1000, 0)
	step := func(d time.Duration, online bool, running []string, want ...string) {
		t.Helper()
		at = at.Add(d)
		if got := w.Update(at, online, running); !slices.Equal(got, want) {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
	a, ab := []string{"a"}, []string{"a", "b"}

	step(0, true, a)            // protected: nothing to say
	step(time.Second, false, a) // a short pause
	step(time.Second, true, a)  // over before the grace period
	step(time.Second, false, a) //
	step(4*time.Second, false, a, "a")
	step(time.Second, false, a) // once
	step(time.Second, false, ab, "b")
	step(time.Second, false, []string{"b"}) // a closed
	step(time.Second, false, ab)            // reopened within the cooldown
	step(time.Minute, false, ab, "a")       // b stayed open: no repeat
	step(time.Second, true, ab)
	step(time.Second, false, ab)
	step(time.Minute, false, ab, "a", "b") // protection lost again later
}
