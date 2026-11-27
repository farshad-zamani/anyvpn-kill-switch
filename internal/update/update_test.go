package update

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestNewer(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"3.0.1", "3.0.0", true}, {"v3.1", "3.0.9", true}, {"4", "3.9.9", true},
		{"3.0.0", "3.0.0", false}, {"2.9.9", "3.0.0", false}, {"3.0.10", "3.0.9", true},
		{"latest", "3.0.0", false}, {"3.0.1", "dev", false},
	} {
		if got := Newer(c.a, c.b); got != c.want {
			t.Error(c.a, c.b, got)
		}
	}
}

// server publishes one release of content, described by manifest.
type server struct {
	*httptest.Server
	manifest []byte
	content  []byte
	tag      string
}

func newServer(t *testing.T, tag string, content []byte) *server {
	s := &server{tag: tag, content: content}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/" + Repo + "/releases/latest":
			if s.tag == "" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			assets := []map[string]string{{"name": "app.exe", "browser_download_url": s.URL + "/app.exe"}}
			if s.manifest != nil {
				assets = append(assets, map[string]string{"name": ManifestName, "browser_download_url": s.URL + "/m"})
			}
			json.NewEncoder(w).Encode(map[string]any{"tag_name": s.tag, "html_url": "https://evil.example/x", "assets": assets})
		case "/m":
			w.Write(s.manifest)
		case "/app.exe":
			w.Write(s.content)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(s.Close)
	return s
}

func publish(t *testing.T, s *server, version string, signed []byte, key ed25519.PrivateKey) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "app.exe")
	if err := os.WriteFile(path, signed, 0o644); err != nil {
		t.Fatal(err)
	}
	m, err := Describe(version, path)
	if err != nil {
		t.Fatal(err)
	}
	m.Sign(key)
	s.manifest, _ = json.Marshal(m)
}

func TestInstallOnlyWhatTheMaintainerSigned(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	_, stranger, _ := ed25519.GenerateKey(rand.Reader)
	good := []byte("new program")
	ctx := context.Background()

	try := func(name string, setup func(*server), want bool) {
		t.Helper()
		s := newServer(t, "v1.2.0", good)
		publish(t, s, "1.2.0", good, key)
		setup(s)
		c := &Client{API: s.URL, PublicKey: pub, Insecure: true}
		r, err := c.Latest(ctx)
		if err != nil {
			t.Fatal(name, err)
		}
		dir := t.TempDir()
		got, err := c.Download(ctx, r, "1.1.0", dir)
		if (err == nil) != want {
			t.Errorf("%s: err=%v", name, err)
		}
		if err != nil {
			if left, _ := os.ReadDir(dir); len(left) != 0 {
				t.Errorf("%s: left a file behind", name)
			}
			return
		}
		if b, _ := os.ReadFile(got); string(b) != string(good) {
			t.Errorf("%s: wrong content", name)
		}
	}
	try("signed release", func(*server) {}, true)
	try("altered file", func(s *server) { s.content = []byte("new pr0gram") }, false)
	try("longer file", func(s *server) { s.content = append(good, '!') }, false)
	try("stranger's signature", func(s *server) { publish(t, s, "1.2.0", good, stranger) }, false)
	try("no manifest", func(s *server) { s.manifest = nil }, false)
	try("old signed release replayed under a new tag", func(s *server) { publish(t, s, "1.0.0", good, key) }, false)
	try("manifest edited after signing", func(s *server) {
		var m Manifest
		json.Unmarshal(s.manifest, &m)
		m.Version = "9.0.0"
		s.manifest, _ = json.Marshal(m)
	}, false)
}

func TestLatest(t *testing.T) {
	s := newServer(t, "", nil)
	c := &Client{API: s.URL, Insecure: true}
	if _, err := c.Latest(context.Background()); !errors.Is(err, ErrNone) {
		t.Fatal(err)
	}
	s.tag = "v1.3.0"
	r, err := c.Latest(context.Background())
	if err != nil || r.Version != "1.3.0" || r.Page != ReleasesPage {
		t.Fatal("a foreign page address must be replaced", r, err)
	}
	c.Insecure = false
	if _, err := c.Latest(context.Background()); err == nil {
		t.Fatal("plain HTTP accepted")
	}
}

func TestSwap(t *testing.T) {
	dir := t.TempDir()
	program, next := filepath.Join(dir, "app.exe"), filepath.Join(dir, "next.tmp")
	os.WriteFile(program, []byte("old"), 0o755)
	os.WriteFile(next, []byte("new"), 0o755)
	if err := Swap(next, program); err != nil {
		t.Fatal(err)
	}
	a, _ := os.ReadFile(program)
	b, _ := os.ReadFile(program + ".old")
	if string(a) != "new" || string(b) != "old" {
		t.Fatal(string(a), string(b))
	}
	// a failed swap leaves the program where it was
	if err := Swap(filepath.Join(dir, "missing"), program); err == nil {
		t.Fatal("expected an error")
	}
	if a, _ := os.ReadFile(program); string(a) != "new" {
		t.Fatal("program lost")
	}
}

func TestBuiltInKey(t *testing.T) {
	if len(PublicKey()) != ed25519.PublicKeySize {
		t.Fatal("no usable public key built in")
	}
}
