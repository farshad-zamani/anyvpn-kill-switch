package notice

import (
	"testing"
	"time"
)

type rig struct {
	q       *Queue
	t       time.Time
	present bool
	shown   []string
}

func newRig() *rig {
	r := &rig{t: time.Unix(1000, 0), present: true}
	r.q = &Queue{
		Settle:  time.Second,
		Show:    func(m Message) { r.shown = append(r.shown, m.Title) },
		Present: func() bool { return r.present },
		Now:     func() time.Time { return r.t },
	}
	return r
}

func (r *rig) post(title string)    { r.q.Post(Message{Title: title}) }
func (r *rig) wait(d time.Duration) { r.t = r.t.Add(d); r.q.Deliver() }
func (r *rig) expect(t *testing.T, want ...string) {
	t.Helper()
	if len(r.shown) != len(want) {
		t.Fatalf("shown %q, want %q", r.shown, want)
	}
	for i := range want {
		if r.shown[i] != want[i] {
			t.Fatalf("shown %q, want %q", r.shown, want)
		}
	}
}

func TestOnlyTheLastOfABurstIsShown(t *testing.T) {
	r := newRig()
	r.post("blocked")
	r.wait(300 * time.Millisecond)
	r.post("paused")
	r.wait(300 * time.Millisecond)
	r.post("open again")
	r.wait(500 * time.Millisecond)
	r.expect(t) // the newest has not settled yet
	r.wait(600 * time.Millisecond)
	r.expect(t, "open again")
	r.wait(10 * time.Second)
	r.expect(t, "open again") // shown once
	if r.q.Dropped() != 2 {
		t.Fatalf("dropped %d, want 2", r.q.Dropped())
	}
}

func TestNothingIsShownWhileNobodyIsThere(t *testing.T) {
	r := newRig()
	r.present = false
	for _, m := range []string{"blocked", "open again", "blocked", "open again", "update available"} {
		r.post(m)
		r.wait(time.Hour)
	}
	r.expect(t)
	r.present = true
	r.wait(250 * time.Millisecond)
	r.expect(t, "update available")
	r.wait(time.Hour)
	r.expect(t, "update available")
}

func TestSeparateMessagesAreAllShown(t *testing.T) {
	r := newRig()
	r.post("blocked")
	r.wait(2 * time.Second)
	r.post("open again")
	r.wait(2 * time.Second)
	r.expect(t, "blocked", "open again")
}
