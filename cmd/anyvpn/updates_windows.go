package main

/*
#include "native.h"
*/
import "C"

// Update checks and installation. Checks run only while protected, so the
// release server is never contacted from an address the user did not accept.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"sync"
	"time"

	"anyvpn/internal/engine"
	"anyvpn/internal/update"
)

const (
	checkEvery = 12 * time.Hour
	retryAfter = time.Hour
)

type uiUpdate struct {
	Version   string `json:"version"` // newer version, if one is known
	Page      string `json:"page"`
	Signed    bool   `json:"signed"` // can be installed from here
	Busy      bool   `json:"busy"`
	Installed bool   `json:"installed"`
	Message   string `json:"message"`
}

type updater struct {
	mu      sync.Mutex
	release update.Release // zero if nothing newer is known
	state   uiUpdate
}

func (u *updater) view() uiUpdate {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.state
}

func (u *updater) set(edit func(*uiUpdate)) {
	u.mu.Lock()
	edit(&u.state)
	u.mu.Unlock()
}

func (d *daemon) updateClient(timeout time.Duration) *update.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	if p := d.prober.Proxy(); p != nil {
		tr.Proxy = http.ProxyURL(p) // a proxy VPN: go the same way the browser does
	}
	tr.DisableKeepAlives = true
	return &update.Client{
		HTTP:      &http.Client{Transport: tr, Timeout: timeout},
		Agent:     userAgent(),
		PublicKey: update.PublicKey(),
	}
}

// checkUpdate asks for the latest release and returns a sentence about it.
func (d *daemon) checkUpdate() (string, error) {
	if d.eng.State() != engine.Armed {
		return "", errors.New("updates are checked only while protected, so that no other address is used for it")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	r, err := d.updateClient(20 * time.Second).Latest(ctx)
	if errors.Is(err, update.ErrNone) {
		return "You have the latest version (" + version + ").", nil
	}
	if err != nil {
		return "", fmt.Errorf("could not check for updates: %w", err)
	}
	if !update.Newer(r.Version, version) {
		return "You have the latest version (" + version + ").", nil
	}
	d.upd.mu.Lock()
	known := d.upd.release.Version == r.Version
	d.upd.release = r
	if !known {
		d.upd.state = uiUpdate{Version: r.Version, Page: r.Page, Signed: r.Signed()}
	}
	d.upd.mu.Unlock()
	if !known {
		d.logf("version %s is available: %s", r.Version, r.Page)
		trayBalloon("Update available", "Version "+r.Version+" is ready. Open the window to install it.", false)
	}
	return "Version " + r.Version + " is available.", nil
}

func (d *daemon) updateLoop() {
	var next time.Time
	armedSince := time.Time{}
	for range time.Tick(5 * time.Second) {
		if d.eng.State() != engine.Armed {
			armedSince = time.Time{}
			continue
		}
		if armedSince.IsZero() {
			armedSince = time.Now()
		}
		// give a connection that has only just opened a moment to settle
		if time.Since(armedSince) < 20*time.Second || time.Now().Before(next) {
			continue
		}
		next = time.Now().Add(checkEvery)
		if _, err := d.checkUpdate(); err != nil {
			d.logf("%v", err)
			next = time.Now().Add(retryAfter)
		}
	}
}

// installUpdate downloads, verifies and puts the new program in place. It runs
// on its own; the window follows it through the state.
func (d *daemon) installUpdate() (string, error) {
	d.upd.mu.Lock()
	r := d.upd.release
	busy, done := d.upd.state.Busy, d.upd.state.Installed
	d.upd.mu.Unlock()
	switch {
	case r.Version == "":
		return "", errors.New("no update is known; check for updates first")
	case done:
		return "Already installed. Restart protection to use it.", nil
	case busy:
		return "The update is being downloaded.", nil
	case !r.Signed():
		return "", errors.New("this release cannot be installed from here; download it from " + r.Page)
	case d.eng.State() != engine.Armed:
		return "", errors.New("updates are downloaded only while protected")
	}
	d.upd.set(func(s *uiUpdate) { s.Busy, s.Message = true, "Downloading…" })
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancel()
		file, err := d.updateClient(10*time.Minute).Download(ctx, r, version, d.dir)
		if err == nil {
			err = update.Swap(file, d.exe)
			if err != nil {
				os.Remove(file)
			}
		}
		if err != nil {
			d.logf("update to %s failed: %v", r.Version, err)
			d.upd.set(func(s *uiUpdate) { s.Busy, s.Message = false, "Update failed: "+err.Error() })
			return
		}
		d.logf("version %s installed", r.Version)
		d.upd.set(func(s *uiUpdate) {
			s.Busy, s.Installed, s.Message = false, true, "Installed. Restart protection to use it."
		})
	}()
	return "Downloading version " + r.Version + " …", nil
}

// restart hands over to the program now on disk. The block filters stay in
// place, so the Internet is closed until the new one has an approval.
func (d *daemon) restart() (string, error) {
	cmd := `"` + d.exe + `" daemon --after ` + strconv.Itoa(os.Getpid())
	if err := spawn(cmd, false); err != nil {
		return "", err
	}
	d.logf("restarting; the Internet stays closed until an accepted address is verified")
	d.quit.Store(true)
	d.eng.SetStopped(true)
	d.saveMemory(false)
	d.closeSites(false)
	d.hist.Flush()
	go func() {
		time.Sleep(500 * time.Millisecond)
		C.tray_quit()
		time.Sleep(500 * time.Millisecond)
		os.Exit(0)
	}()
	return "Restarting …", nil
}
