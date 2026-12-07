package main

// Protected programs: they may use the Internet only while protection is on and
// the address is accepted. The firewall does the blocking; this file keeps the
// list and tells the user when one of them is running without Internet.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"anyvpn/internal/config"
	"anyvpn/internal/engine"
	"anyvpn/internal/guard"
)

// Blocking one of these would break Windows itself rather than a program.
var untouchable = []string{"svchost.exe", "lsass.exe", "services.exe", "wininit.exe", "winlogon.exe",
	"csrss.exe", "smss.exe", "system", "anyvpnkillswitch.exe"}

// guardable checks a program the user wants to protect.
func (d *daemon) guardable(path string) error {
	st, err := os.Stat(path)
	if err != nil || st.IsDir() || !filepath.IsAbs(path) || !strings.EqualFold(filepath.Ext(path), ".exe") {
		return errors.New("choose an existing .exe file: " + path)
	}
	name := filepath.Base(path)
	if slices.Contains(untouchable, strings.ToLower(name)) || strings.EqualFold(path, d.exe) {
		return errors.New(name + " cannot be a protected program")
	}
	if containsPath(d.cfg.Allow, path) {
		return errors.New(name + " is one of your VPN programs: it must be able to reconnect while the Internet is blocked.\n" +
			"Remove it from the VPN program list first")
	}
	return nil
}

func (d *daemon) guardCmd(r request) (string, error) {
	list := slices.Clone(d.cfg.Guard)
	arg := strings.Trim(strings.TrimSpace(r.Arg), `"`)
	switch r.Cmd {
	case "guard-add":
		if err := d.guardable(arg); err != nil {
			return "", err
		}
		if containsPath(list, arg) {
			break
		}
		// a new location of a program that was not found takes its place
		list = slices.DeleteFunc(list, func(old string) bool {
			return strings.EqualFold(filepath.Base(old), filepath.Base(arg)) && !fileExists(old)
		})
		if len(list) >= config.MaxGuard {
			return "", fmt.Errorf("at most %d programs can be protected", config.MaxGuard)
		}
		list = append(list, arg)
	case "guard-remove":
		if n, err := strconv.Atoi(arg); err == nil && n >= 1 && n <= len(list) {
			list = slices.Delete(list, n-1, n)
		} else if containsPath(list, arg) {
			list = slices.DeleteFunc(list, func(a string) bool { return strings.EqualFold(a, arg) })
		} else {
			return "", errors.New("give the number shown by 'guard list'")
		}
	}
	if r.Cmd != "guard-list" {
		if err := d.fw.SetGuard(list); err != nil {
			d.fw.SetGuard(d.cfg.Guard) // keep what is saved
			return "", fmt.Errorf("the firewall refused the change; try again: %w", err)
		}
		if err := d.change(func(c *config.Config) { c.Guard = list }); err != nil {
			return "", err
		}
		d.logf("protected programs: %d", len(list))
	}
	if len(list) == 0 {
		return "No protected programs.", nil
	}
	var b strings.Builder
	b.WriteString("Online only while protected:\n")
	for i, p := range list {
		note := ""
		if !fileExists(p) {
			note = "   (NOT FOUND: add its new location)"
		}
		fmt.Fprintf(&b, "  %d. %s%s\n", i+1, p, note)
	}
	return b.String(), nil
}

// guardedOnline reports whether the protected programs have Internet now.
func (d *daemon) guardedOnline() bool { return !d.standby && d.eng.State() == engine.Armed }

func fileExists(path string) bool {
	st, err := os.Stat(path)
	return err == nil && !st.IsDir()
}

// disk lets guard.Successor look around.
type disk struct{}

func (disk) Names(dir string) []string {
	entries, _ := os.ReadDir(dir)
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}

func (disk) Exists(file string) bool { return fileExists(file) }

// movedWatch follows protected programs that change their location.
type movedWatch struct {
	missing map[string]int  // checks in a row that did not find the file
	told    map[string]bool // the user has been asked
	failed  map[string]bool // new locations that could not be protected
}

// followPrograms keeps the protection on programs that were updated into a new
// folder, and asks the user about those that cannot be found.
func (d *daemon) followPrograms(w *movedWatch) {
	if w.missing == nil {
		w.missing, w.told, w.failed = map[string]int{}, map[string]bool{}, map[string]bool{}
	}
	for _, path := range d.snap.Load().Guard {
		gone := !fileExists(path)
		if next := guard.Successor(path, gone, disk{}); next != "" && !w.failed[next] {
			protected := containsPath(d.snap.Load().Guard, next)
			// protect the new copy; once the old file is gone, forget it
			if !protected || gone {
				if err := d.moveProtection(path, next, gone); err != nil {
					w.failed[next] = true
					d.logf("protected program %s has a new version at %s that could not be protected: %v", path, next, err)
				} else {
					if !protected {
						d.logf("protected program updated, the new file is protected too: %s", next)
						trayBalloon("Protected: new version of "+filepath.Base(next),
							"The program was updated. Its new location is protected: "+filepath.Dir(next), false)
					}
					continue
				}
			}
		}
		if !gone {
			delete(w.missing, path)
			delete(w.told, path)
			continue
		}
		// a program being updated in place is missing for a moment
		if w.missing[path]++; w.missing[path] >= 3 && !w.told[path] {
			w.told[path] = d.askForNewLocation(path)
		}
	}
}

// moveProtection protects next, and forgets old if it is gone.
func (d *daemon) moveProtection(old, next string, gone bool) error {
	d.opMu.Lock()
	defer d.opMu.Unlock()
	if d.quit.Load() {
		return errors.New("closing")
	}
	list := slices.Clone(d.cfg.Guard)
	if !containsPath(list, next) {
		if err := d.guardable(next); err != nil {
			return err
		}
		list = append(list, next)
	}
	if gone {
		list = slices.DeleteFunc(list, func(p string) bool { return strings.EqualFold(p, old) })
	}
	if len(list) > config.MaxGuard {
		return fmt.Errorf("at most %d programs can be protected", config.MaxGuard)
	}
	if err := d.fw.SetGuard(list); err != nil {
		d.fw.SetGuard(d.cfg.Guard)
		return err
	}
	return d.change(func(c *config.Config) { c.Guard = list })
}

// askForNewLocation warns that a protected program was not found and offers to
// choose it. It reports whether the user was asked.
func (d *daemon) askForNewLocation(path string) bool {
	if !d.asking.CompareAndSwap(false, true) {
		return false // another question is on screen: ask later
	}
	name := filepath.Base(path)
	d.logf("protected program not found, so not blocked where it is now: %s", path)
	trayBalloon("Protected program not found: "+name, "It may have moved or been updated. Tell AnyVPN Kill Switch where it is.", true)
	go func() {
		defer d.asking.Store(false)
		if !msgBox(name+" is not at its old location any more, so it is NOT blocked if it now runs from somewhere else:\n\n"+
			path+"\n\nIt was probably updated, moved or removed. Choose its new location, so that it stays offline without protection?",
			appName+": program not found", true) {
			return
		}
		dir := filepath.Dir(path)
		for !isDir(dir) && filepath.Dir(dir) != dir {
			dir = filepath.Dir(dir)
		}
		chosen := chooseProgram("Where is "+name+" now?", dir)
		if chosen == "" {
			return
		}
		if err := d.moveProtection(path, chosen, true); err != nil {
			msgBox(err.Error(), appName, false)
			return
		}
		d.logf("protected program %s is now %s", name, chosen)
		trayBalloon("Protected again: "+filepath.Base(chosen), chosen, false)
	}()
	return true
}

func isDir(path string) bool {
	st, err := os.Stat(path)
	return err == nil && st.IsDir()
}

// guardLoop tells the user when a protected program is running without Internet.
func (d *daemon) guardLoop() {
	d.watcher.Grace, d.watcher.Cooldown = 4*time.Second, 30*time.Second
	n := 0
	var moved movedWatch
	for range time.Tick(time.Second) {
		if d.quit.Load() {
			continue
		}
		n++
		if n%10 == 0 {
			d.fw.RepairGuard()
		}
		if n%3 == 0 {
			d.followPrograms(&moved)
		}
		list := d.snap.Load().Guard
		online := d.guardedOnline()
		var running []string
		if !online {
			running = runningPrograms(list)
		}
		for _, path := range d.watcher.Update(time.Now(), online, running) {
			d.tellGuarded(path)
		}
	}
}

func (d *daemon) tellGuarded(path string) {
	name := filepath.Base(path)
	d.logf("protected program %s is running without protection: it has no Internet", name)
	d.explain("No Internet for "+name, name+" wants to use the Internet.\n\n"+
		"It may do so only while AnyVPN Kill Switch is fully on and shows Protected, so it has no Internet now.")
}

// explain tells the user why something is blocked and offers the way out.
func (d *daemon) explain(title, text string) {
	trayBalloon(title, "It works only while AnyVPN Kill Switch is on and shows Protected.", true)
	// The window shows it already; nobody at the computer could answer.
	if windowOpen(true) || userAway() || !d.asking.CompareAndSwap(false, true) {
		return // and one question at a time
	}
	go func() {
		defer d.asking.Store(false)
		text += "\n\n"
		if d.standby {
			if askUntil(text+"Turn protection on now?", appName, func() bool { return windowOpen(false) }) {
				if r := d.handle(request{Cmd: "start"}); !r.OK {
					msgBox(r.Text, appName, false)
				}
			}
			return
		}
		if askUntil(text+"Open AnyVPN Kill Switch?", appName, func() bool { return d.guardedOnline() || windowOpen(false) }) {
			d.openWindow()
		}
	}()
}
