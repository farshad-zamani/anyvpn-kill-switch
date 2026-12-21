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
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf16"
	"unsafe"

	"anyvpn/internal/config"
	"anyvpn/internal/geo"
	"anyvpn/internal/policy"
	"anyvpn/internal/sites"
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
	after   bool                   // started to take over after an update
	picked  atomic.Pointer[string] // protected program whose path is shown

	added      string // a short note after adding a site (under draw)
	addedUntil time.Time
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
	// Pure bookkeeping is done at once, in the order the user clicked. It may
	// not take draw: render holds it while waiting for this thread.
	switch action {
	case C.UI_RANGE_FROM_ROWS:
		showRange(text)
		return
	case C.UI_GUARD_PICKED:
		go mainWindow.pick(text)
		return
	case C.UI_NICS_OPENED:
		adapters.opened()
		return
	case C.UI_NICS_CLOSED:
		adapters.closed()
		return
	case C.UI_NIC_ENABLE, C.UI_NIC_DISABLE, C.UI_NIC_PREFER, C.UI_NIC_AUTO:
		go adapters.act(int(action), text)
		return
	case C.UI_NIC_SETTINGS:
		go openAdapterSettings()
		return
	case C.UI_LOCATION_SETTINGS:
		go C.sys_open_location_settings()
		return
	case C.UI_NIC_HIDE, C.UI_NIC_UNHIDE:
		adapters.hide(strings.Fields(text), action == C.UI_NIC_HIDE)
		return
	case C.UI_NIC_WATCH: // ticked, flags of the row, id, name
		if f := strings.SplitN(text, "\t", 4); len(f) == 4 {
			flags, _ := strconv.Atoi(f[1])
			adapters.setWatched(f[2], f[3], flags, f[0] == "1")
		}
		return
	case C.UI_NIC_SHOW_HIDDEN:
		adapters.setShowHidden(text == "1")
		return
	}
	// never block the window's thread: the work updates the window itself
	go mainWindow.do(int(action), text)
}

// rangeFromRows turns "size\nkey\nkey..." into the text of the range box and a
// note about it. An empty range means there is none to offer.
func rangeFromRows(text string) (ranges, hint string) {
	f := strings.Fields(text)
	if len(f) < 2 {
		return "", ""
	}
	size, _ := strconv.Atoi(f[0])
	var selected []netip.Prefix
	for _, key := range f[1:] {
		p, err := config.ParseRange(key)
		if err != nil {
			return "", err.Error()
		}
		selected = append(selected, p)
	}
	out, err := policy.BuildRanges(selected, policy.RangeSize(max(size, 0)))
	if err != nil {
		return "", err.Error()
	}
	var s []string
	for _, p := range out {
		s = append(s, p.String())
	}
	ranges = strings.Join(s, ", ")
	return ranges, "Covers " + policy.SizeText(out) + ". Press “Always allow this range” to accept it."
}

// showRange fills the range box. It runs on the window's own thread.
func showRange(text string) {
	ranges, hint := rangeFromRows(text)
	var r *C.wchar_t // nil leaves the box as it is
	if ranges != "" {
		r = wstr(ranges)
	}
	C.gui_range(r, wstr(hint))
}

// pick remembers which protected program was clicked, to show its full path.
func (w *window) pick(index string) {
	state, _ := w.current()
	i, err := strconv.Atoi(index)
	if err != nil || i < 0 || i >= len(state.Guard) {
		return
	}
	w.picked.Store(&state.Guard[i])
	w.setText(C.UI_INFO, "Selected: "+state.Guard[i])
	w.forget("t" + strconv.Itoa(C.UI_INFO))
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
	for i := 0; ; i++ {
		w.refresh()
		if i%3 == 0 {
			w.location()
		}
		time.Sleep(time.Second)
	}
}

// location shows whether the location services of Windows are on: then the
// computer can be found from the Wi-Fi networks around it, VPN or not.
func (w *window) location() {
	on := C.sys_location_on() != 0
	w.draw.Lock()
	defer w.draw.Unlock()
	if w.changed("location", strconv.FormatBool(on)) {
		n := C.int(0)
		if on {
			n = 1
		}
		C.gui_location(n)
	}
}

// start turns protection on if the program is not running at all. A program
// whose protection the user turned off stays off.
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

func (w *window) tell(text string)     { C.gui_ask(wstr(text), C.UI_ASK_TELL) }
func (w *window) ask(text string) bool { return C.gui_ask(wstr(text), C.UI_ASK_CAREFUL) != 0 }

// agree asks about something that only adds protection: Enter says yes.
func (w *window) agree(text string) bool { return C.gui_ask(wstr(text), C.UI_ASK_AGREE) != 0 }

// choose asks yes, no or cancel: 1, 2 or 0.
func (w *window) choose(text string) int { return int(C.gui_ask(wstr(text), C.UI_ASK_CHOOSE)) }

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
	info := u.Info
	if time.Now().Before(w.addedUntil) {
		info = w.added
	}
	if p := w.picked.Load(); p != nil {
		switch {
		case slices.Contains(u.Missing, *p):
			info = "Not found: " + *p + "   (press “Add programs” and choose its new location)"
		case slices.Contains(u.Guard, *p):
			info = "Selected: " + *p
		default:
			w.picked.Store(nil)
		}
	}
	text(C.UI_INFO, info)
	warning := u.Warning
	if u.Update.Message != "" && !u.Update.Busy && !u.Update.Installed {
		warning = u.Update.Message // for example why an update failed
	}
	text(C.UI_WARNING, warning)
	power := "Turn off"
	if !running || u.Standby {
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
	if w.changed("enable", fmt.Sprint(running, u.Approve, u.Standby)) {
		C.gui_enable(b2i(running), b2i(u.Approve), b2i(running && !u.Standby))
	}
	if running && w.changed("autostart", fmt.Sprint(u.Autostart)) {
		C.gui_autostart(b2i(u.Autostart))
	}

	countries := func(key string, list C.int, codes []string) {
		var items []string
		for _, c := range codes {
			items = append(items, countryItem(c))
		}
		if s := strings.Join(items, "\n"); w.changed(key, s) {
			C.gui_list(list, wstr(s))
		}
	}
	countries("blocked", C.UI_LIST_BLOCKED, u.Blocked)
	countries("always", C.UI_LIST_ALWAYS, u.Always)
	if s := strings.Join(programNames(u.Guard, u.Missing), "\n"); w.changed("guard", s) {
		C.gui_list(C.UI_LIST_GUARD, wstr(s))
	}
	if s := strings.Join(u.Sites, "\n"); w.changed("sites", s) {
		C.gui_list(C.UI_LIST_SITES, wstr(s))
	}
	var rows strings.Builder
	for _, x := range u.Rows {
		fmt.Fprintf(&rows, "%s\t%s\t%s\t%s\t%s\n", clean(x.Key), clean(x.Country), clean(x.Provider), clean(x.Status), clean(x.Last))
	}
	if w.changed("rows", rows.String()) {
		C.gui_list(C.UI_LIST_ROWS, wstr(rows.String()))
	}
}

// programNames is the short form of the protected programs, with the folder
// added where two share a name and a mark on those that were not found.
func programNames(paths, missing []string) []string {
	count := map[string]int{}
	for _, p := range paths {
		count[strings.ToLower(filepath.Base(p))]++
	}
	var out []string
	for _, p := range paths {
		name := filepath.Base(p)
		if count[strings.ToLower(name)] > 1 {
			name += "  (" + filepath.Base(filepath.Dir(p)) + ")"
		}
		if slices.Contains(missing, p) {
			name = "⚠ " + name + "  - not found"
		}
		out = append(out, clean(name))
	}
	return out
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
		w.forget("autostart") // a choice that is not carried out must not stay shown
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
		w.power(state, running)
	case C.UI_ADD_COUNTRY:
		code := codeOf(arg)
		text := "Block " + geo.CountryName(code) + "?\n\nWhenever your address is in this country there will be no Internet."
		if state.Country == code {
			text = "Your address is in " + geo.CountryName(code) + " right now.\n\nBlocking it will cut the Internet immediately. Continue?"
		}
		if slices.Contains(state.Always, code) {
			text += "\n\nIt is removed from the always allowed countries."
		}
		if code != "" && w.ask(text) {
			w.command("country", "block "+code)
		}
	case C.UI_DEL_COUNTRY:
		if code := codeOf(arg); code != "" && w.ask("Remove "+geo.CountryName(code)+" from the blocked countries?") {
			w.command("country", "unblock "+code)
		}
	case C.UI_ADD_ALWAYS:
		code := codeOf(arg)
		text := "Always allow " + geo.CountryName(code) + "?\n\nAny address in this country gets Internet without being approved, " +
			"and a block ends by itself when your address is there.\n\nNever add the country of your real connection."
		if slices.Contains(state.Blocked, code) {
			text += "\n\nIt is removed from the blocked countries."
		}
		if code != "" && w.ask(text) {
			w.command("country", "allow "+code)
		}
	case C.UI_DEL_ALWAYS:
		code := codeOf(arg)
		text := "Stop always allowing " + geo.CountryName(code) + "?"
		if code != "" && state.Country == code {
			text += "\n\nYour address is there now; the Internet is blocked unless it was approved."
		}
		if code != "" && w.ask(text) {
			w.command("country", "unallow "+code)
		}
	case C.UI_ROW_ALLOW:
		w.rows("allow", strings.Fields(arg), state)
	case C.UI_ROW_BLOCK:
		w.rows("block", strings.Fields(arg), state)
	case C.UI_ROW_REMOVE:
		w.rows("remove", strings.Fields(arg), state)
	case C.UI_ADD_RANGE:
		w.addRanges(arg)
	case C.UI_PROGRAMS:
		w.programs(state.Allowed)
	case C.UI_ADD_GUARD:
		w.addGuard(state)
	case C.UI_DEL_GUARD:
		if i, err := strconv.Atoi(arg); err == nil && i >= 0 && i < len(state.Guard) {
			path := state.Guard[i]
			if w.ask("Stop protecting " + filepath.Base(path) + "?\n\n" + path +
				"\n\nIt may then use the Internet also while protection is off.") {
				w.command("guard-remove", path)
			}
		}
	case C.UI_ADD_SITE:
		w.addSite(arg, state)
	case C.UI_DEL_SITE:
		if arg != "" && w.ask("Stop protecting "+arg+"?\n\nIt may then open also while protection is off.") {
			w.command("site-remove", arg)
		}
	case C.UI_AUTOSTART:
		if arg == "on" && state.Unsafe && !w.ask(unsafeFolderText) {
			return
		}
		w.command("autostart", arg)
		w.forget("autostart")
	case C.UI_CHECK_UPDATE:
		if !running || state.Standby {
			w.tell("Turn protection on first; updates are checked only while protected.")
		} else if r, ok := w.command("update-check", ""); ok {
			w.tell(r.Text)
		}
	case C.UI_UPDATE:
		w.update(state.Update)
	}
}

// power turns protection on or off. The program hands over to a new process,
// which is waited for.
func (w *window) power(state uiState, running bool) {
	wait := func(want string) {
		for i := 0; i < 60; i++ {
			time.Sleep(250 * time.Millisecond)
			if r, err := callDaemon("ping", ""); err == nil && r.Text == want {
				return
			}
		}
	}
	switch {
	case !running:
		w.start()
	case state.Standby:
		w.setText(C.UI_HEADLINE, "Turning protection on…")
		if _, ok := w.command("start", ""); ok {
			wait("on")
		}
	case w.ask(turnOffText):
		if _, ok := w.command("stop", ""); ok {
			wait("off")
		}
	}
}

// rows applies one decision to every selected address.
func (w *window) rows(verb string, keys []string, state uiState) {
	if len(keys) == 0 {
		return
	}
	if slices.Contains(keys, state.Current) && !state.Standby {
		question := map[string]string{
			"block":  " is the address in use now.\n\nThe Internet will be cut immediately. Continue?",
			"remove": " is the address in use now.\n\nRemoving it can block the Internet. Continue?",
		}[verb]
		if question != "" && !w.ask(state.Current+question) {
			return
		}
	}
	for _, key := range keys {
		if _, ok := w.command("history", verb+" "+key); !ok {
			return
		}
	}
}

// addRanges accepts one range or address, or several separated by commas.
func (w *window) addRanges(text string) {
	list := strings.FieldsFunc(text, func(r rune) bool { return r == ',' || r == ';' || r == ' ' || r == '\t' })
	var ranges []netip.Prefix
	for _, s := range list {
		p, err := config.ParseRange(s)
		if err != nil {
			w.tell(err.Error())
			return
		}
		ranges = append(ranges, p)
	}
	if len(ranges) > 1 || (len(ranges) == 1 && !ranges[0].IsSingleIP()) {
		if !w.ask("Always allow " + strings.Join(list, ", ") + "?\n\n" + policy.SizeText(ranges) +
			" get Internet without being approved.") {
			return
		}
	}
	for _, s := range list {
		if _, ok := w.command("history", "allow "+s); !ok {
			return
		}
	}
}

// addGuard offers running programs and the file chooser.
func (w *window) addGuard(state uiState) {
	r, ok := w.command("procs", "")
	if !ok {
		return
	}
	lines := []string{"i\tChoose program files…", "s\t", "h\tOr one that is using the network now:"}
	paths := []string{"browse", "", ""}
	for _, line := range strings.Split(r.Text, "\n") {
		path, _, ok := strings.Cut(line, "\t")
		if !ok || containsPath(state.Guard, path) || containsPath(state.Allowed, path) || len(paths) > 33 {
			continue
		}
		lines = append(lines, "i\t"+programLabel(path))
		paths = append(paths, path)
	}
	n := int(C.gui_menu(wstr(strings.Join(lines, "\n")), C.UI_AT_GUARD))
	if n < 1 || n > len(paths) || paths[n-1] == "" {
		return
	}
	chosen := []string{paths[n-1]}
	if chosen[0] == "browse" {
		chosen = browsePrograms()
	} else if !w.ask("Let " + filepath.Base(chosen[0]) + " use the Internet only while protected?\n\n" + chosen[0]) {
		return
	}
	added := 0
	for _, path := range chosen {
		if _, ok := w.command("guard-add", path); ok {
			added++
		}
	}
	if added > 0 && len(state.Guard)+len(state.Sites) == 0 {
		w.offerAutostart(state)
	}
}

// addSite protects what was typed into the box, in whatever form.
func (w *window) addSite(text string, state uiState) {
	entered, err := sites.Parse(text)
	if err != nil {
		w.tell(err.Error())
		return
	}
	var chosen, known []string
	for _, domain := range entered {
		if by, ok := sites.Match(domain, state.Sites); ok {
			known = append(known, domain+" is already protected (by "+by+").")
			continue
		}
		// one address inside a site: ask what is meant
		if whole := sites.Whole(domain); whole != domain {
			switch w.choose("You entered " + domain + ".\n\nProtect the whole site " + whole + "?\n\n" +
				"Yes:  " + whole + " with every address in it (recommended)\nNo:  only " + domain + " and what is under it") {
			case 1:
				domain = whole
			case 0:
				return
			}
		}
		chosen, _ = sites.Add(chosen, domain)
	}
	if len(chosen) == 0 {
		w.tell(strings.Join(known, "\n"))
		C.gui_text(C.UI_SITE_BOX, wstr(""))
		return
	}
	question := "Protect " + strings.Join(chosen, ", ") + "?\n\n" +
		"Every address of it, all subdomains included, opens only while protection is on and shows Protected. " +
		"Otherwise it stays blocked in every browser, also while this app is closed."
	if len(state.Sites) == 0 {
		question += "\n\nSo that every subdomain is covered, Chrome, Edge, Brave and Firefox are set to use Windows' DNS " +
			"(their own secure DNS is turned off and they may say they are managed). Restart your browser once."
	}
	if !w.agree(question) {
		return
	}
	if _, ok := w.command("site-add", strings.Join(chosen, " ")); !ok {
		return
	}
	C.gui_text(C.UI_SITE_BOX, wstr(""))
	w.draw.Lock()
	w.added = "Added " + strings.Join(chosen, ", ") + ". It opens while protected; turn protection off to see it blocked."
	w.addedUntil = time.Now().Add(15 * time.Second)
	w.draw.Unlock()
	if len(state.Guard)+len(state.Sites) == 0 {
		w.offerAutostart(state)
	}
}

// offerAutostart is asked once, when the first program or site is protected.
func (w *window) offerAutostart(state uiState) {
	if state.Autostart {
		return
	}
	if w.ask("Added. It stays blocked even while AnyVPN Kill Switch is closed.\n\n" +
		"Start AnyVPN Kill Switch with Windows, so that it keeps watch from the beginning and tells you why something is blocked?") {
		if !state.Unsafe || w.ask(unsafeFolderText) {
			w.command("autostart", "on")
			w.forget("autostart")
		}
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
		if !w.ask("Restart protection now to use the new version?\n\nThe Internet stays closed until your accepted address is verified again.") {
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
	n := int(C.gui_menu(wstr(strings.Join(lines, "\n")), C.UI_AT_VPN))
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
