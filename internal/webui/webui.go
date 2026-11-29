// Package webui serves the window of the program on Linux and macOS: a page on
// this computer only, and the channel the command line talks to it.
//
// The program runs as root, so the page is protected carefully. It listens on
// the loopback interface only; requests must name that address in their Host
// header, which stops other web sites from reaching it through a DNS name of
// their own; and every command needs a token. The token is handed out for a code
// that works once and for a short while, which only root can ask for.
package webui

import (
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"anyvpn/internal/daemon"
	"anyvpn/internal/geo"
)

//go:embed ui
var files embed.FS

const (
	codeLife = 2 * time.Minute
	maxCodes = 8
	maxBody  = 16 << 10
)

// Backend runs commands.
type Backend interface {
	Handle(daemon.Request) daemon.Response
}

// Server is safe for concurrent use.
type Server struct {
	backend Backend
	token   string

	mu    sync.Mutex
	codes map[string]time.Time
	now   func() time.Time

	port atomic.Int32 // of the page; 0 while there is none
}

func random() string {
	var b [24]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err) // without randomness nothing here is safe
	}
	return hex.EncodeToString(b[:])
}

// New makes a server with a token of its own.
func New(b Backend) *Server {
	return &Server{backend: b, token: random(), codes: map[string]time.Time{}, now: time.Now}
}

// Code returns a code that can be exchanged for the token once.
func (s *Server) Code() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	for c, until := range s.codes {
		if now.After(until) || len(s.codes) >= maxCodes {
			delete(s.codes, c)
		}
	}
	c := random()
	s.codes[c] = now.Add(codeLife)
	return c
}

func (s *Server) redeem(code string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	until, ok := s.codes[code]
	delete(s.codes, code)
	return ok && !s.now().After(until)
}

func reply(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func read(w http.ResponseWriter, r *http.Request, v any) bool {
	// a form on another site cannot send this type without asking first
	if t, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || t != "application/json" {
		http.Error(w, "send JSON", http.StatusUnsupportedMediaType)
		return false
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody)).Decode(v); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return false
	}
	return true
}

func (s *Server) command(w http.ResponseWriter, r *http.Request) {
	var q daemon.Request
	if read(w, r, &q) {
		reply(w, s.backend.Handle(q))
	}
}

type country struct {
	Code string `json:"code"`
	Name string `json:"name"`
}

// Link is what the control channel answers to a request for a code.
type Link struct {
	Code string `json:"code"`
	Port int    `json:"port"` // 0: the page is not available
}

// Web is the handler of the page, which listens on port.
func (s *Server) Web(port int) http.Handler {
	s.port.Store(int32(port))
	ui, err := fs.Sub(files, "ui")
	if err != nil {
		panic(err)
	}
	mux := http.NewServeMux()
	mux.Handle("GET /", http.FileServerFS(ui))
	mux.HandleFunc("POST /api/login", func(w http.ResponseWriter, r *http.Request) {
		var q struct {
			Code string `json:"code"`
		}
		if !read(w, r, &q) {
			return
		}
		if !s.redeem(q.Code) {
			http.Error(w, "that link has been used or has expired", http.StatusForbidden)
			return
		}
		reply(w, map[string]string{"token": s.token})
	})
	authorised := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			given, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
			if !ok || subtle.ConstantTimeCompare([]byte(given), []byte(s.token)) != 1 {
				http.Error(w, "open the window again", http.StatusUnauthorized)
				return
			}
			h(w, r)
		}
	}
	mux.HandleFunc("POST /api/command", authorised(s.command))
	mux.HandleFunc("GET /api/countries", authorised(func(w http.ResponseWriter, _ *http.Request) {
		var out []country
		for _, c := range geo.Countries() {
			out = append(out, country{c.Code, c.Name})
		}
		reply(w, out)
	}))

	hosts := map[string]bool{}
	for _, h := range []string{"127.0.0.1", "localhost", "::1"} {
		hosts[net.JoinHostPort(h, strconv.Itoa(port))] = true
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		if !hosts[r.Host] {
			http.Error(w, "use http://127.0.0.1", http.StatusForbidden)
			return
		}
		if o := r.Header.Get("Origin"); o != "" && o != "http://"+r.Host {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

// Control is the handler of the command line's channel, a socket only root can
// open, so it needs no token.
func (s *Server) Control() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/command", s.command)
	mux.HandleFunc("POST /api/code", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, Link{Code: s.Code(), Port: int(s.port.Load())})
	})
	return mux
}
