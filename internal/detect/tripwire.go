package detect

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// A tripwire is a connection that is kept open and used all the time. A TCP
// connection is tied to the public address it was opened from: when a VPN drops
// or changes exit - even far upstream, on a phone or a router, where Windows
// sees nothing - the connection is reset or stops answering. A reset is noticed
// the moment it arrives, much sooner than the next periodic address check.

const (
	twSlots      = 2               // connections kept open
	twBeat       = time.Second     // heartbeat per connection (slots are staggered)
	twStallMin   = 2 * time.Second // an unanswered heartbeat older than this ends the connection
	twStallMax   = 6 * time.Second
	twAlarmEvery = 20 * time.Second // at most one alarm per target in this period
	twMinBeats   = 2                // a connection must have proven itself before its loss means anything
)

// TargetStatus describes one tripwire connection.
type TargetStatus struct {
	Host string
	Up   bool
	RTT  time.Duration
	Err  string
}

// Tripwire keeps sentinel connections open.
type Tripwire struct {
	Targets []string
	Dial    func(ctx context.Context, addr string) (net.Conn, error)
	TLS     *tls.Config // optional, for tests
	Agent   string
	Beat    time.Duration // optional, for tests
	OnPulse func()
	OnBreak func(reason string)

	mu      sync.Mutex
	status  [twSlots]TargetStatus
	conns   [twSlots]net.Conn
	gen     uint64 // bumped by Reset
	alarmed map[string]time.Time
	nextTg  int
	wake    chan struct{}
}

// Start runs the connections until ctx ends.
func (t *Tripwire) Start(ctx context.Context) {
	if len(t.Targets) == 0 {
		return
	}
	if t.Beat == 0 {
		t.Beat = twBeat
	}
	t.mu.Lock()
	t.alarmed = map[string]time.Time{}
	t.wake = make(chan struct{})
	t.mu.Unlock()
	for i := 0; i < min(twSlots, len(t.Targets)); i++ {
		go t.run(ctx, i)
	}
}

// Reset drops every connection without raising an alarm, so that new ones are
// opened over the current network path.
func (t *Tripwire) Reset() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.gen++
	for _, c := range t.conns {
		if c != nil {
			c.Close()
		}
	}
	if t.wake != nil {
		close(t.wake)
		t.wake = make(chan struct{})
	}
}

// Status returns the state of each connection.
func (t *Tripwire) Status() []TargetStatus {
	t.mu.Lock()
	defer t.mu.Unlock()
	var out []TargetStatus
	for _, s := range t.status {
		if s.Host != "" {
			out = append(out, s)
		}
	}
	return out
}

func (t *Tripwire) target(slot int) string {
	t.mu.Lock()
	defer t.mu.Unlock()
	// Prefer a target no other slot is using.
	for range t.Targets {
		s := t.Targets[t.nextTg%len(t.Targets)]
		t.nextTg++
		used := false
		for i, st := range t.status {
			used = used || (i != slot && st.Up && strings.Contains(s, "//"+st.Host+"/"))
		}
		if !used {
			return s
		}
	}
	return t.Targets[slot%len(t.Targets)]
}

func (t *Tripwire) setStatus(slot int, s TargetStatus) {
	t.mu.Lock()
	t.status[slot] = s
	t.mu.Unlock()
}

func (t *Tripwire) run(ctx context.Context, slot int) {
	// Stagger the slots so that together they beat twice as often.
	select {
	case <-time.After(time.Duration(slot) * t.Beat / twSlots):
	case <-ctx.Done():
		return
	}
	target := t.target(slot)
	fails := 0
	for ctx.Err() == nil {
		t.mu.Lock()
		gen, wake := t.gen, t.wake
		t.mu.Unlock()

		beats, err := t.hold(ctx, slot, target, gen)

		t.mu.Lock()
		reset := gen != t.gen
		t.conns[slot] = nil
		t.mu.Unlock()
		if ctx.Err() != nil {
			return
		}
		graceful := errors.Is(err, errServerClosed)
		if errors.Is(err, errServerRefused) {
			beats = 0 // counts as a target that does not work
		}
		switch {
		case reset || graceful:
			fails = 0
		case beats >= twMinBeats:
			fails = 0
			var stall errStall
			if !errors.As(err, &stall) { // silence is judged by the engine across all detectors
				t.alarm(target, err)
			}
		default:
			fails++
			target = t.target(slot) // this one does not work here; try another
		}
		u, _ := url.Parse(target)
		host := ""
		if u != nil {
			host = u.Host
		}
		msg := ""
		if err != nil && !reset && !graceful {
			msg = err.Error()
		}
		t.setStatus(slot, TargetStatus{Host: host, Err: msg})

		delay := time.Duration(min(fails, 5)) * time.Second
		if delay == 0 {
			delay = 100 * time.Millisecond
		}
		select {
		case <-ctx.Done():
			return
		case <-wake: // Reset: reconnect now
			fails = 0
		case <-time.After(delay):
		}
	}
}

func (t *Tripwire) alarm(target string, err error) {
	u, _ := url.Parse(target)
	t.mu.Lock()
	last := t.alarmed[target]
	ok := time.Since(last) >= twAlarmEvery
	if ok {
		t.alarmed[target] = time.Now()
	}
	t.mu.Unlock()
	if ok && t.OnBreak != nil {
		t.OnBreak(fmt.Sprintf("the connection to %s broke (%s)", u.Host, shortError(err)))
	}
}

func shortError(err error) string {
	s := err.Error()
	switch {
	case errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF):
		return "closed without notice"
	case strings.Contains(s, "forcibly closed") || strings.Contains(s, "reset by peer"):
		return "reset"
	case strings.Contains(s, "aborted"):
		return "aborted"
	}
	if len(s) > 60 {
		s = s[len(s)-60:]
	}
	return s
}

var (
	errServerClosed  = errors.New("server announced it would close")
	errServerRefused = errors.New("server refused the request")
)

type errStall time.Duration

func (e errStall) Error() string {
	return fmt.Sprintf("no answer for %s", time.Duration(e).Round(100*time.Millisecond))
}

// hold opens one connection and beats on it until it ends. It returns how many
// heartbeats were answered.
func (t *Tripwire) hold(ctx context.Context, slot int, target string, gen uint64) (beats int, err error) {
	u, err := url.Parse(target)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return 0, errors.New("sentinel must be an https URL")
	}
	addr := u.Host
	if u.Port() == "" {
		addr = net.JoinHostPort(u.Hostname(), "443")
	}
	dctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	raw, err := t.Dial(dctx, addr)
	if err != nil {
		return 0, err
	}
	cfg := &tls.Config{}
	if t.TLS != nil {
		cfg = t.TLS.Clone()
	}
	cfg.ServerName = u.Hostname()
	cfg.MinVersion = tls.VersionTLS12
	cfg.NextProtos = []string{"http/1.1"}
	conn := tls.Client(raw, cfg)
	defer conn.Close()
	t.mu.Lock()
	if gen != t.gen {
		t.mu.Unlock()
		return 0, nil
	}
	t.conns[slot] = conn
	t.mu.Unlock()
	if err := conn.HandshakeContext(dctx); err != nil {
		return 0, err
	}

	req := "GET " + u.RequestURI() + " HTTP/1.1\r\nHost: " + u.Host + "\r\nUser-Agent: " + t.Agent + "\r\n\r\n"

	// The reader is always blocked in Read, so a reset is seen as it arrives.
	type reply struct {
		close bool
		err   error
	}
	replies := make(chan reply, 4)
	done := make(chan struct{})
	defer close(done)
	go func() {
		br := bufio.NewReader(conn)
		for {
			var r reply
			resp, err := http.ReadResponse(br, nil)
			if err == nil {
				_, err = io.Copy(io.Discard, io.LimitReader(resp.Body, 16<<10))
				resp.Body.Close()
				r.close = resp.Close
				if err == nil && resp.StatusCode >= 400 {
					err = errServerRefused // rate limit and the like: not a path change
				}
			}
			r.err = err
			select {
			case replies <- r:
			case <-done:
				return
			}
			if err != nil || r.close {
				return
			}
		}
	}()

	var sentAt time.Time
	var srtt time.Duration
	waiting := false
	send := func() error {
		sentAt, waiting = time.Now(), true
		conn.SetWriteDeadline(time.Now().Add(twStallMax))
		_, err := io.WriteString(conn, req)
		return err
	}
	if err := send(); err != nil {
		return 0, err
	}
	next := time.NewTimer(time.Hour)
	next.Stop()
	defer next.Stop()
	stall := time.NewTimer(twStallMax)
	defer stall.Stop()
	for {
		select {
		case <-ctx.Done():
			return beats, ctx.Err()
		case r := <-replies:
			if r.err != nil {
				return beats, r.err
			}
			rtt := time.Since(sentAt)
			if srtt == 0 {
				srtt = rtt
			} else {
				srtt = (7*srtt + rtt) / 8
			}
			waiting = false
			stall.Stop()
			beats++
			t.setStatus(slot, TargetStatus{Host: u.Host, Up: true, RTT: srtt})
			if t.OnPulse != nil {
				t.OnPulse()
			}
			if r.close {
				return beats, errServerClosed
			}
			next.Reset(max(0, t.Beat-rtt))
		case <-next.C:
			if !waiting {
				if err := send(); err != nil {
					return beats, err
				}
				limit := min(twStallMax, max(twStallMin, 4*srtt))
				stall.Reset(limit)
			}
		case <-stall.C:
			return beats, errStall(time.Since(sentAt))
		}
	}
}
