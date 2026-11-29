package pf

// pf has no rules that expire, so a second small process closes the gate if the
// program stops saying that it is alive. They talk over a pipe:
//
//	rules <n>\n<n bytes>   the rules that close the gate
//	beat\n                 the program is alive
//	stop\n                 end without doing anything
//
// If nothing arrives for the timeout, or the pipe ends without "stop" (the
// program died), the closing rules are applied.

import (
	"bufio"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

const maxRules = 1 << 16

// Rules writes the message that hands over the closing rules.
func RulesMessage(rules string) string { return fmt.Sprintf("rules %d\n%s", len(rules), rules) }

// The other messages.
const (
	Beat = "beat\n"
	Stop = "stop\n"
)

type message struct {
	word  string
	rules string
}

func read(r io.Reader, out chan<- message) {
	defer close(out)
	b := bufio.NewReader(r)
	for {
		line, err := b.ReadString('\n')
		if err != nil {
			return
		}
		word, n, _ := strings.Cut(strings.TrimSuffix(line, "\n"), " ")
		m := message{word: word}
		if word == "rules" {
			size, err := strconv.Atoi(n)
			if err != nil || size < 0 || size > maxRules {
				return
			}
			buf := make([]byte, size)
			if _, err := io.ReadFull(b, buf); err != nil {
				return
			}
			m.rules = string(buf)
		}
		out <- m
	}
}

// Watch reads messages from r until it ends, and calls close with the closing
// rules when the program has stopped being alive.
func Watch(r io.Reader, timeout time.Duration, close func(rules string)) {
	messages := make(chan message)
	go read(r, messages)
	var rules string
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		select {
		case m, ok := <-messages:
			if !ok {
				if rules != "" {
					close(rules)
				}
				return
			}
			switch m.word {
			case "stop":
				return
			case "rules":
				rules = m.rules
			}
			timer.Reset(timeout)
		case <-timer.C:
			if rules != "" {
				close(rules) // once, until the program is heard from again
			}
		}
	}
}
