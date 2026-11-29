package daemon

// Update checks. Linux and macOS packages are installed with the system's tools,
// so the program only tells that a newer version exists. Checks run only while
// protected, so that no other address is used for them.

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"

	"anyvpn/internal/detect"
	"anyvpn/internal/update"
)

const (
	checkEvery = 12 * time.Hour
	retryAfter = time.Hour
)

type updateView struct {
	Version string `json:"version"` // newer version, if one is known
	Page    string `json:"page"`
}

type updater struct {
	mu    sync.Mutex
	state updateView
}

func (u *updater) view() updateView {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.state
}

// latest is the newest release; a variable so that tests do not ask GitHub.
var latest = func(ctx context.Context, agent, proxy string) (update.Release, error) {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	if u := detect.ProxyURL(proxy); u != nil {
		tr.Proxy = http.ProxyURL(u) // a proxy VPN: go the same way the browser does
	}
	tr.DisableKeepAlives = true
	c := &update.Client{HTTP: &http.Client{Transport: tr, Timeout: 20 * time.Second}, Agent: agent}
	return c.Latest(ctx)
}

func (d *Daemon) checkUpdate() (string, error) {
	if !d.sitesAllowed() {
		return "", errors.New("updates are checked only while protected, so that no other address is used for it")
	}
	ctx, cancel := context.WithTimeout(d.ctx, 20*time.Second)
	defer cancel()
	server, _ := d.p.Proxy()
	r, err := latest(ctx, "anyvpn-killswitch/"+d.version, server)
	if errors.Is(err, update.ErrNone) {
		return "You have the latest version (" + d.version + ").", nil
	}
	if err != nil {
		return "", errors.New("could not check for updates: " + err.Error())
	}
	if !update.Newer(r.Version, d.version) {
		return "You have the latest version (" + d.version + ").", nil
	}
	d.upd.mu.Lock()
	known := d.upd.state.Version
	d.upd.state = updateView{Version: r.Version, Page: r.Page}
	d.upd.mu.Unlock()
	if known != r.Version {
		d.p.Notify("Update available", "Version "+r.Version+" is available: "+r.Page, false)
	}
	return "Version " + r.Version + " is available: " + r.Page, nil
}

func (d *Daemon) updateLoop() {
	defer d.wg.Done()
	wait := time.Minute
	for {
		select {
		case <-d.ctx.Done():
			return
		case <-time.After(wait):
		}
		if !d.sitesAllowed() {
			wait = time.Minute
			continue
		}
		wait = checkEvery
		if _, err := d.checkUpdate(); err != nil {
			d.logf("update check: %v", err)
			wait = retryAfter
		}
	}
}
