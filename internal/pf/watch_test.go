package pf

import (
	"io"
	"sync"
	"testing"
	"time"
)

type calls struct {
	mu sync.Mutex
	n  []string
}

func (c *calls) add(s string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.n = append(c.n, s)
}

func (c *calls) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.n)
}

func start(timeout time.Duration) (*io.PipeWriter, *calls, chan struct{}) {
	r, w := io.Pipe()
	c, done := &calls{}, make(chan struct{})
	go func() {
		Watch(r, timeout, c.add)
		close(done)
	}()
	return w, c, done
}

func TestWatchClosesWhenTheProgramDies(t *testing.T) {
	w, c, done := start(time.Minute)
	io.WriteString(w, RulesMessage("block all\n")+Beat)
	w.Close()
	<-done
	if c.count() != 1 || c.n[0] != "block all\n" {
		t.Fatal(c.n)
	}
}

func TestWatchLeavesAloneWhenToldToStop(t *testing.T) {
	w, c, done := start(time.Minute)
	io.WriteString(w, RulesMessage("block all\n")+Stop)
	<-done
	if c.count() != 0 {
		t.Fatal(c.n)
	}
}

func TestWatchClosesWhenTheProgramFreezes(t *testing.T) {
	w, c, done := start(300 * time.Millisecond)
	io.WriteString(w, RulesMessage("block all\n"))
	for range 5 {
		time.Sleep(100 * time.Millisecond)
		io.WriteString(w, Beat)
	}
	if c.count() != 0 {
		t.Fatal("closed although it was beating")
	}
	time.Sleep(700 * time.Millisecond)
	if c.count() != 1 {
		t.Fatal("did not close, or closed again and again:", c.count())
	}
	io.WriteString(w, Beat+Stop)
	<-done
}
