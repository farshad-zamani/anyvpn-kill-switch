package main

/*
#include <stdlib.h>
#include "native.h"
*/
import "C"

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf16"
	"unsafe"

	"anyvpn/internal/geo"
)

// The vendor's links. The tags let the site count visits that come from the app.
const (
	siteURL    = "https://cloudtart.com/?utm_source=anyvpn-kill-switch&utm_medium=app"
	contactURL = "https://cloudtart.com/contact/?utm_source=anyvpn-kill-switch&utm_medium=app"
)

// callDaemon is a variable so that the window can be tried with sample data.
var callDaemon = call

// protectionLeftBehind reports filters of a protection program that is gone.
var protectionLeftBehind = leftover

type window struct {
	action  sync.Mutex // one user action at a time
	draw    sync.Mutex // guards what was last drawn
	state   uiState
	shown   map[string]string
	running bool
	after   bool // started to take over after an update
}

var mainWindow = &window{shown: map[string]string{}}

// runGUI shows the window and returns when it is closed.
func runGUI(afterUpdate bool) {
	if C.gui_focus_existing() != 0 {
		return
	}
	mainWindow.after = afterUpdate
	runtime.LockOSThread()
	C.gui_run(wstr(version))
}

func wideString(p *C.wchar_t) string {
	if p == nil {
		return ""
	}
	var u []uint16
	for q := unsafe.Pointer(p); *(*uint16)(q) != 0; q = unsafe.Add(q, 2) {
		u = append(u, *(*uint16)(q))
	}
	return string(utf16.Decode(u))
}

//export goGUI
func goGUI(action C.int, arg *C.wchar_t) {
	text := wideString(arg)
	if action == C.UI_READY {
		go mainWindow.watch()
		return
	}
	// never block the window's thread: the work updates the window itself
	go mainWindow.do(int(action), text)
}

func (w *window) watch() {
	w.setText(C.UI_HEADLINE, "Starting")
	var lines strings.Builder
	for _, c := range geo.Countries() {
		fmt.Fprintf(&lines, "%s (%s)\n", c.Name, c.Code)
	}
	C.gui_list(C.UI_LIST_COUNTRIES, wstr(lines.String()))
	if w.after {
		// the new protection program is taking over by itself
		for i := 0; i < 40; i++ {
			if _, err := callDaemon("ping", ""); err == nil {
				break
			}
			time.Sleep(250 * time.Millisecond)
		}
	}
	w.start()
	for {
		w.refresh()
		time.Sleep(time.Second)
	}
}

// start turns protection on if it is not running.
func (w *window) start() {
	if _, err := callDaemon("ping", ""); err == nil {
		return
	}
	w.setText(C.UI_HEADLINE, "Turning protection on…")
	if err := ensureDaemon(); err != nil {
		w.tell(err.Error())
	}
}

func leftover() bool { return C.wf_leftover() != 0 }

func (w *window) tell(text string)     { C.gui_ask(wstr(text), 0) }
func (w *window) ask(text string) bool { return C.gui_ask(wstr(text), 1) != 0 }

// setText writes a text field if it changed.
func (w *window) setText(field C.int, text string) {
	w.draw.Lock()
	defer w.draw.Unlock()
	if w.changed("t"+strconv.Itoa(int(field)), text) {
		C.gui_text(field, wstr(text))
	}
}

// changed remembers value under key and reports whether it differs. The caller
// holds draw.
func (w *window) changed(key, value string) bool {
	if old, ok := w.shown[key]; ok && old == value {
		return false
	}
	w.shown[key] = value
	return true
}

func clean(s string) string { return strings.NewReplacer("\t", " ", "\n", " ", "\r", " ").Replace(s) }

func countryItem(code string) string { return geo.CountryName(code) + " (" + code + ")" }

// codeOf extracts the code from "Name (CC)".
func codeOf(item string) string {
	i := strings.LastIndex(item, "(")
	if i < 0 || len(item) < i+4 {
		return ""
	}
	return item[i+1 : i+3]
}

func (w *window) refresh() {
	r, err := callDaemon("ui", "")
	var u uiState
	running := err == nil && r.OK && json.Unmarshal([]byte(r.Text), &u) == nil
	if !running {
		if err != nil && !errors.Is(err, errNotRunning) {
			return // busy for a moment: keep what is shown
		}
		u = uiState{Color: colorGray, Headline: "Protection is off",
			Detail: "The Internet is open and nothing is watched.", Version: version}
		if protectionLeftBehind() {
			u.Color, u.Headline = colorRed, "Internet blocked: protection stopped unexpectedly"
			u.Detail = "Turn it on again, then approve your address."
		}
	}
	w.render(u, running)
}

func (w *window) render(u uiState, running bool) {
	w.draw.Lock()
	defer w.draw.Unlock()
	w.state, w.running = u, running
	text := func(field C.int, s string) {
		if w.changed("t"+strconv.Itoa(int(field)), s) {
			C.gui_text(field, wstr(s))
		}
	}
	if w.changed("color", strconv.Itoa(u.Color)) {
		C.gui_color(C.int(u.Color))
	}
	text(C.UI_HEADLINE, u.Headline)
	text(C.UI_DETAIL, u.Detail)
	text(C.UI_INFO, u.Info)
	warning := u.Warning
	if u.Update.Message != "" && !u.Update.Busy && !u.Update.Installed {
		warning = u.Update.Message // for example why an update failed
	}
	text(C.UI_WARNING, warning)
	power := "Turn off"
	if !running {
		power = "Turn on"
	}
	text(C.UI_POWER_BUTTON, power)

	button := ""
	switch up := u.Update; {
	case up.Installed:
		button = "Restart to finish update"
	case up.Busy:
		button = "Downloading update…"
	case up.Version != "":
		button = "Update to " + up.Version
	}
	text(C.UI_UPDATE_BUTTON, button)

	b2i := func(b bool) C.int {
		if b {
			return 1
		}
		return 0
	}
	if w.changed("enable", fmt.Sprint(running, u.Approve)) {
		C.gui_enable(b2i(running), b2i(u.Approve))
	}
	follow := slices.Index([]string{"ip", "country", "network"}, u.Follow)
	if w.changed("follow", strconv.Itoa(follow)) {
		C.gui_follow(C.int(follow))
	}

	var blocked []string
	for _, c := range u.Blocked {
		blocked = append(blocked, countryItem(c))
	}
	if list := strings.Join(blocked, "\n"); w.changed("blocked", list) {
		C.gui_list(C.UI_LIST_BLOCKED, wstr(list))
	}
	var rows strings.Builder
	for _, x := range u.Rows {
		fmt.Fprintf(&rows, "%s\t%s\t%s\t%s\t%s\n", clean(x.Key), clean(x.Country), clean(x.Provider), clean(x.Status), clean(x.Last))
	}
	if w.changed("rows", rows.String()) {
		C.gui_list(C.UI_LIST_ROWS, wstr(rows.String()))
	}
}

// command runs a command and shows why if it failed.
func (w *window) command(cmd, arg string) (response, bool) {
	r, err := callDaemon(cmd, arg)
	switch {
	case err != nil:
		w.tell(err.Error())
		return r, false
	case !r.OK:
		w.tell(r.Text)
		return r, false
	}
	return r, true
}

func (w *window) current() (uiState, bool) {
	w.draw.Lock()
	defer w.draw.Unlock()
	return w.state, w.running
}

func (w *window) do(action int, arg string) {
	// links work even while another action waits for an answer
	switch action {
	case C.UI_SITE:
		openURL(siteURL)
		return
	case C.UI_CONTACT:
		openURL(contactURL)
		return
	}
	if !w.action.TryLock() {
		w.forget("follow") // a choice that is not carried out must not stay shown
		return
	}
	defer w.action.Unlock()
	defer w.refresh()
	state, running := w.current()

	switch action {
	case C.UI_APPROVE:
		w.setText(C.UI_HEADLINE, "Reading your address…")
		r, ok := w.command("prepare", "")
		if ok && w.ask("Current public addresses:\n\n"+r.Text+"\nAccept them and reconnect?") {
			w.command("approve", strconv.Itoa(r.ID))
		}
	case C.UI_BLOCK:
		w.command("block", "")
	case C.UI_CHECK:
		w.setText(C.UI_INFO, "Checking…")
		w.command("check", "")
		w.forget("t" + strconv.Itoa(C.UI_INFO))
	case C.UI_POWER:
		if !running {
			w.start()
		} else if w.ask("Turn protection off?\n\nFrom then on nothing stops the Internet when your address changes.") {
			w.command("stop", "")
		}
	case C.UI_FOLLOW:
		if i, err := strconv.Atoi(arg); err == nil && i >= 0 && i < 3 {
			w.command("follow", []string{"ip", "country", "network"}[i])
			w.forget("follow")
		}
	case C.UI_ADD_COUNTRY:
		code := codeOf(arg)
		text := "Block " + geo.CountryName(code) + "?\n\nWhenever your address is in this country there will be no Internet."
		if state.Country == code {
			text = "Your address is in " + geo.CountryName(code) + " right now.\n\nBlocking it will cut the Internet immediately. Continue?"
		}
		if code != "" && w.ask(text) {
			w.command("country", "block "+code)
		}
	case C.UI_DEL_COUNTRY:
		if code := codeOf(arg); code != "" && w.ask("Allow addresses in "+geo.CountryName(code)+" again?") {
			w.command("country", "unblock "+code)
		}
	case C.UI_ROW_ALLOW:
		w.command("history", "allow "+arg)
	case C.UI_ROW_BLOCK:
		if arg != state.Current || w.ask(arg+" is the address in use now.\n\nThe Internet will be cut immediately. Continue?") {
			w.command("history", "block "+arg)
		}
	case C.UI_ROW_REMOVE:
		if arg != state.Current || w.ask(arg+" is the address in use now.\n\nRemoving it can block the Internet. Continue?") {
			w.command("history", "remove "+arg)
		}
	case C.UI_ADD_RANGE:
		w.command("history", "allow "+strings.TrimSpace(arg))
	case C.UI_PROGRAMS:
		w.programs(state.Allowed)
	case C.UI_CHECK_UPDATE:
		if !running {
			w.tell("Turn protection on first; updates are checked only while protected.")
		} else if r, ok := w.command("update-check", ""); ok {
			w.tell(r.Text)
		}
	case C.UI_UPDATE:
		w.update(state.Update)
	}
}

// forget makes the next refresh draw key again.
func (w *window) forget(key string) {
	w.draw.Lock()
	delete(w.shown, key)
	w.draw.Unlock()
}

func (w *window) update(u uiUpdate) {
	switch {
	case u.Installed:
		if !w.ask("Restart protection now to use the new version?\n\nThe Internet stays closed until you approve your address again.") {
			return
		}
		if _, ok := w.command("restart", ""); !ok {
			return
		}
		exe, err := os.Executable()
		if err == nil {
			err = spawn(`"`+exe+`" ui --after `+strconv.Itoa(os.Getpid()), false)
		}
		if err != nil {
			w.tell("The new version is running. Open the window again from the tray icon.")
		}
		C.gui_close()
	case u.Busy || u.Version == "":
	case !u.Signed:
		openURL(u.Page)
	case w.ask("Download and install version " + u.Version + "?\n\nThe file is accepted only if it carries the maintainer's signature."):
		w.command("update-install", "")
	}
}

func menuText(s string) string { return strings.ReplaceAll(clean(s), "&", "&&") }

func programLabel(path string) string {
	dir := filepath.Dir(path)
	if r := []rune(dir); len(r) > 48 {
		dir = "…" + string(r[len(r)-47:])
	}
	return menuText(filepath.Base(path) + "   (" + dir + ")")
}

// programs shows the menu of programs that stay online while blocked.
func (w *window) programs(allowed []string) {
	r, ok := w.command("procs", "")
	if !ok {
		return
	}
	type entry struct {
		path    string
		allowed int // 1 based position in the allow list, 0 if not allowed
		likely  bool
	}
	var lines []string
	var entries []entry
	add := func(kind, text string, e entry) {
		lines = append(lines, kind+"\t"+text)
		entries = append(entries, e)
	}
	add("h", "Online even while blocked (click to remove):", entry{})
	for i, p := range allowed {
		add("c", programLabel(p), entry{path: p, allowed: i + 1})
	}
	if len(allowed) == 0 {
		add("h", "   none", entry{})
	}
	add("s", "", entry{})
	add("h", "Allow your VPN program:", entry{})
	var others []entry
	for _, line := range strings.Split(r.Text, "\n") {
		path, mark, ok := strings.Cut(line, "\t")
		if !ok || slices.ContainsFunc(allowed, func(a string) bool { return strings.EqualFold(a, path) }) {
			continue
		}
		others = append(others, entry{path: path, likely: mark == "*"})
	}
	// those connected outside the tunnel first
	slices.SortStableFunc(others, func(a, b entry) int {
		switch {
		case a.likely == b.likely:
			return 0
		case a.likely:
			return -1
		}
		return 1
	})
	if len(others) > 30 {
		others = others[:30]
	}
	for _, e := range others {
		text := programLabel(e.path)
		if e.likely {
			text = "★ " + text + "  possibly your VPN"
		}
		add("i", text, e)
	}
	n := int(C.gui_menu(wstr(strings.Join(lines, "\n"))))
	if n < 1 || n > len(entries) || entries[n-1].path == "" {
		return
	}
	e := entries[n-1]
	name := filepath.Base(e.path)
	if e.allowed > 0 {
		if w.ask("Stop allowing " + name + " while the Internet is blocked?") {
			w.command("allow-remove", strconv.Itoa(e.allowed))
		}
		return
	}
	if w.ask("Allow " + name + " to use the Internet even while blocked?\n\n" + e.path +
		"\n\nAllow only your VPN program. For a proxy type client this lets your browser leak through it.") {
		w.command("allow-add", e.path)
	}
}
