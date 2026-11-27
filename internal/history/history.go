// Package history remembers which public addresses have been accepted, so the
// user can look at them and decide which to keep.
package history

import (
	"encoding/json"
	"net/netip"
	"os"
	"slices"
	"sync"
	"time"
)

// Limit is how many addresses are kept; the least recently used go first.
const Limit = 300

// Entry is one address that was accepted at least once.
type Entry struct {
	IP      netip.Addr `json:"ip"`
	Country string     `json:"country,omitempty"`
	ASN     uint32     `json:"asn,omitempty"`
	Org     string     `json:"org,omitempty"`
	First   time.Time  `json:"first"`
	Last    time.Time  `json:"last"`
}

// Store is safe for concurrent use.
type Store struct {
	mu      sync.Mutex
	path    string
	entries map[netip.Addr]*Entry
	dirty   bool
}

// Open reads path. A missing file is an empty history; a damaged one is
// reported and replaced on the next save.
func Open(path string) (*Store, error) {
	s := &Store{path: path, entries: map[netip.Addr]*Entry{}}
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	var list []Entry
	if err := json.Unmarshal(b, &list); err != nil {
		return s, err
	}
	for _, e := range list {
		if e.IP.IsValid() {
			s.entries[e.IP] = &e
		}
	}
	return s, nil
}

// Record notes that ip was accepted now.
func (s *Store) Record(ip netip.Addr, country string, asn uint32, org string, now time.Time) {
	ip = ip.Unmap()
	if !ip.IsValid() {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.entries[ip]
	if e == nil {
		if len(s.entries) >= Limit {
			var oldest netip.Addr
			var at time.Time
			for k, v := range s.entries {
				if at.IsZero() || v.Last.Before(at) {
					oldest, at = k, v.Last
				}
			}
			delete(s.entries, oldest)
		}
		e = &Entry{IP: ip, First: now}
		s.entries[ip] = e
		s.dirty = true
	}
	if country != "" && country != e.Country {
		e.Country, s.dirty = country, true
	}
	if asn != 0 && asn != e.ASN {
		e.ASN, e.Org, s.dirty = asn, org, true
	}
	// "Last used" is only worth a write about once a minute.
	if now.Sub(e.Last) >= time.Minute {
		s.dirty = true
	}
	e.Last = now
}

// Remove forgets ip.
func (s *Store) Remove(ip netip.Addr) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.entries[ip.Unmap()]; ok {
		delete(s.entries, ip.Unmap())
		s.dirty = true
	}
}

// List returns the entries, most recently used first.
func (s *Store) List() []Entry {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Entry, 0, len(s.entries))
	for _, e := range s.entries {
		out = append(out, *e)
	}
	slices.SortFunc(out, func(a, b Entry) int {
		if c := b.Last.Compare(a.Last); c != 0 {
			return c
		}
		return a.IP.Compare(b.IP)
	})
	return out
}

// Flush writes the history if it changed since the last write.
func (s *Store) Flush() error {
	s.mu.Lock()
	dirty := s.dirty
	s.dirty = false
	s.mu.Unlock()
	if !dirty {
		return nil
	}
	b, err := json.MarshalIndent(s.List(), "", "  ")
	if err != nil {
		return err
	}
	// write beside the file and rename, so a crash cannot leave half a file
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err == nil {
		err = os.Rename(tmp, s.path)
	}
	if err != nil {
		s.mu.Lock()
		s.dirty = true
		s.mu.Unlock()
	}
	return err
}
