// Package update finds newer releases on GitHub and installs them.
//
// The program runs with Administrator rights, so it installs only what carries a
// valid Ed25519 signature made with the maintainer's private key. Taking over
// the download server alone is therefore not enough to push a program to users.
package update

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	// Repo is the GitHub repository releases come from.
	Repo = "farshad-zamani/anyvpn-kill-switch"
	// ManifestName is the signed description attached to every release.
	ManifestName = "update.json"
	// product is part of what is signed, so a signature cannot be moved elsewhere.
	product  = "anyvpn-kill-switch"
	maxSize  = 100 << 20
	maxSmall = 1 << 20
)

// ReleasesPage is where people download by hand.
const ReleasesPage = "https://github.com/" + Repo + "/releases/latest"

// Release is a published version.
type Release struct {
	Version string
	Page    string
	Assets  map[string]string // file name -> download URL
}

// Signed reports whether the release can be installed from inside the program.
func (r Release) Signed() bool { return r.Assets[ManifestName] != "" }

// Manifest describes the file of a release.
type Manifest struct {
	Version   string `json:"version"`
	File      string `json:"file"`
	SHA256    string `json:"sha256"`
	Size      int64  `json:"size"`
	Signature string `json:"signature"`
}

func (m Manifest) message() []byte {
	return []byte(strings.Join([]string{product, m.Version, m.File, strings.ToLower(m.SHA256), strconv.FormatInt(m.Size, 10)}, "\n"))
}

// Sign fills in the signature.
func (m *Manifest) Sign(key ed25519.PrivateKey) {
	m.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(key, m.message()))
}

// Verify checks the signature.
func (m Manifest) Verify(key ed25519.PublicKey) error {
	sig, err := base64.StdEncoding.DecodeString(m.Signature)
	if err != nil || len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, m.message(), sig) {
		return errors.New("the update is not signed by the maintainer")
	}
	return nil
}

// Describe builds an unsigned manifest for a file on disk.
func Describe(version, path string) (Manifest, error) {
	f, err := os.Open(path)
	if err != nil {
		return Manifest{}, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return Manifest{}, err
	}
	return Manifest{Version: strings.TrimPrefix(version, "v"), File: filepath.Base(path), SHA256: hex.EncodeToString(h.Sum(nil)), Size: n}, nil
}

func parts(v string) ([3]int, bool) {
	var out [3]int
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	v, _, _ = strings.Cut(v, "-")
	f := strings.Split(v, ".")
	if len(f) < 1 || len(f) > 3 {
		return out, false
	}
	for i, s := range f {
		n, err := strconv.Atoi(s)
		if err != nil || n < 0 {
			return out, false
		}
		out[i] = n
	}
	return out, true
}

// Newer reports whether version a is newer than b. Unreadable versions are never newer.
func Newer(a, b string) bool {
	x, ok1 := parts(a)
	y, ok2 := parts(b)
	if !ok1 || !ok2 {
		return false
	}
	for i := range x {
		if x[i] != y[i] {
			return x[i] > y[i]
		}
	}
	return false
}

// Client talks to the release server.
type Client struct {
	HTTP      *http.Client
	API       string // overridden by tests
	Agent     string
	PublicKey ed25519.PublicKey
	Insecure  bool // tests only: allow plain HTTP downloads
}

func (c *Client) get(ctx context.Context, address string) (*http.Response, error) {
	u, err := url.Parse(address)
	if err != nil || (u.Scheme != "https" && !c.Insecure) {
		return nil, errors.New("refusing a download that is not HTTPS")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", c.Agent)
	h := c.HTTP
	if h == nil {
		h = http.DefaultClient
	}
	resp, err := h.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, &statusError{resp.StatusCode, resp.Status}
	}
	return resp, nil
}

type statusError struct {
	code int
	text string
}

func (e *statusError) Error() string { return "release server answered " + e.text }

// ErrNone means nothing has been released yet.
var ErrNone = errors.New("no release has been published")

// Latest returns the newest release. Pre-releases are not offered.
func (c *Client) Latest(ctx context.Context) (Release, error) {
	api := c.API
	if api == "" {
		api = "https://api.github.com"
	}
	resp, err := c.get(ctx, api+"/repos/"+Repo+"/releases/latest")
	if err != nil {
		var s *statusError
		if errors.As(err, &s) && s.code == http.StatusNotFound {
			return Release{}, ErrNone
		}
		return Release{}, err
	}
	defer resp.Body.Close()
	var raw struct {
		Tag    string `json:"tag_name"`
		Page   string `json:"html_url"`
		Assets []struct {
			Name string `json:"name"`
			URL  string `json:"browser_download_url"`
		} `json:"assets"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxSmall)).Decode(&raw); err != nil {
		return Release{}, err
	}
	if _, ok := parts(raw.Tag); !ok {
		return Release{}, fmt.Errorf("unreadable release version %q", raw.Tag)
	}
	r := Release{Version: strings.TrimPrefix(raw.Tag, "v"), Page: raw.Page, Assets: map[string]string{}}
	// The page is opened in a browser: only accept the project's own.
	if !strings.HasPrefix(r.Page, "https://github.com/"+Repo+"/") {
		r.Page = ReleasesPage
	}
	for _, a := range raw.Assets {
		r.Assets[a.Name] = a.URL
	}
	return r, nil
}

// Download fetches the program of r into dir after checking that its manifest is
// signed, is for exactly this release, and is newer than current.
func (c *Client) Download(ctx context.Context, r Release, current, dir string) (string, error) {
	if !r.Signed() {
		return "", errors.New("this release cannot be installed automatically; download it from the release page")
	}
	resp, err := c.get(ctx, r.Assets[ManifestName])
	if err != nil {
		return "", err
	}
	var m Manifest
	err = json.NewDecoder(io.LimitReader(resp.Body, maxSmall)).Decode(&m)
	resp.Body.Close()
	if err != nil {
		return "", fmt.Errorf("unreadable update description: %w", err)
	}
	if err := m.Verify(c.PublicKey); err != nil {
		return "", err
	}
	if m.Version != r.Version || !Newer(m.Version, current) {
		return "", fmt.Errorf("the signed update is version %s, not a newer version than %s", m.Version, current)
	}
	if m.Size <= 0 || m.Size > maxSize || r.Assets[m.File] == "" {
		return "", errors.New("the update description does not match the release")
	}
	resp, err = c.get(ctx, r.Assets[m.File])
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	out := filepath.Join(dir, "update-"+m.Version+".tmp")
	f, err := os.OpenFile(out, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, m.Size+1))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil && (n != m.Size || !strings.EqualFold(hex.EncodeToString(h.Sum(nil)), m.SHA256)) {
		err = errors.New("the downloaded file is damaged or was altered")
	}
	if err != nil {
		os.Remove(out)
		return "", err
	}
	return out, nil
}

// Swap puts downloaded in the place of program. Windows allows renaming a
// running program; the old one is kept as <name>.old until the next start.
func Swap(downloaded, program string) error {
	old := program + ".old"
	os.Remove(old)
	if err := os.Rename(program, old); err != nil {
		return err
	}
	if err := os.Rename(downloaded, program); err != nil {
		if back := os.Rename(old, program); back != nil {
			return fmt.Errorf("%v; the old program is now %s", err, old)
		}
		return err
	}
	return nil
}
