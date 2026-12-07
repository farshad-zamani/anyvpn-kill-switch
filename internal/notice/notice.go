// Package notice decides when a message for the person at the computer is
// shown. Only the newest message counts: one that arrives while another is
// still waiting replaces it, and nothing is shown while nobody is there.
//
// Windows keeps every notification it could not show, for example while the
// computer was left alone, and plays all of them one after another when the
// person returns. Most of them are out of date by then. This queue hands
// Windows a single, current message instead.
package notice

import (
	"sync"
	"time"
)

// Message is one notification.
type Message struct {
	Title, Text string
	Warning     bool
}

// Queue holds at most one message. Set its fields before the first Post.
type Queue struct {
	// Show displays a message. It is called from the queue's own goroutine.
	Show func(Message)
	// Present reports whether someone is at the computer. Nil means always.
	Present func() bool
	// Settle is how long a message waits for a newer one, so that of a burst
	// of messages only the last is shown.
	Settle time.Duration
	// Now is the clock; nil means time.Now.
	Now func() time.Time

	mu      sync.Mutex
	next    *Message
	at      time.Time // when next was posted
	dropped int       // replaced before they could be shown
	once    sync.Once
}

func (q *Queue) now() time.Time {
	if q.Now != nil {
		return q.Now()
	}
	return time.Now()
}

// Post asks for m to be shown. A message that is still waiting is dropped.
func (q *Queue) Post(m Message) {
	q.mu.Lock()
	if q.next != nil {
		q.dropped++
	}
	q.next, q.at = &m, q.now()
	q.mu.Unlock()
	q.once.Do(func() { go q.run() })
}

// Dropped returns how many messages were replaced by newer ones.
func (q *Queue) Dropped() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.dropped
}

func (q *Queue) run() {
	for range time.Tick(250 * time.Millisecond) {
		q.Deliver()
	}
}

// Deliver shows the waiting message if it is due: it has settled and someone
// is at the computer. It reports whether a message was shown.
func (q *Queue) Deliver() bool {
	q.mu.Lock()
	m, at := q.next, q.at
	q.mu.Unlock()
	if m == nil || q.now().Sub(at) < q.Settle {
		return false
	}
	if q.Present != nil && !q.Present() {
		return false // kept: a newer one may still replace it
	}
	q.mu.Lock()
	if q.next != m { // a newer one arrived meanwhile: it has to settle first
		q.mu.Unlock()
		return false
	}
	q.next = nil
	q.mu.Unlock()
	q.Show(*m)
	return true
}
