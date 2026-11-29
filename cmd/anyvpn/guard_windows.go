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
		fmt.Fprintf(&b, "  %d. %s\n", i+1, p)
	}
	return b.String(), nil
}

// guardedOnline reports whether the protected programs have Internet now.
func (d *daemon) guardedOnline() bool { return !d.standby && d.eng.State() == engine.Armed }

// guardLoop tells the user when a protected program is running without Internet.
func (d *daemon) guardLoop() {
	d.watcher.Grace, d.watcher.Cooldown = 4*time.Second, 30*time.Second
	n := 0
	for range time.Tick(time.Second) {
		if d.quit.Load() {
			continue
		}
		if n++; n%10 == 0 {
			d.fw.RepairGuard()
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
	if !d.asking.CompareAndSwap(false, true) {
		return // one question at a time
	}
	go func() {
		defer d.asking.Store(false)
		text += "\n\n"
		if d.standby {
			if msgBox(text+"Turn protection on now?", appName, true) {
				if r := d.handle(request{Cmd: "start"}); !r.OK {
					msgBox(r.Text, appName, false)
				}
			}
			return
		}
		if msgBox(text+"Open AnyVPN Kill Switch?", appName, true) {
			d.openWindow()
		}
	}()
}
