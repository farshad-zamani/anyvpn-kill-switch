package main

/*
#include "native.h"
*/
import "C"

// The window of the network adapters, and the watch on those the user ticked.
// The program's window runs with Administrator rights, so it reads and changes
// the adapters itself; the protection program only sees the network change, as
// with any other change, and speaks up about watched adapters.

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"anyvpn/internal/netadapters"
)

const (
	adaptersFile  = "anyvpn-adapters.json"        // the preferred adapter, to give it back
	choicesFile   = "anyvpn-adapter-choices.json" // hidden and watched adapters
	adaptersEvery = 5 * time.Second
	watchEvery    = 3 * time.Second
)

// adapterManager is a variable so that the window can be tried with sample data.
var adapterManager = func() netadapters.Manager {
	dir := "."
	if exe, err := os.Executable(); err == nil {
		dir = filepath.Dir(exe)
	}
	return netadapters.Manager{Run: netadapters.PowerShell, State: filepath.Join(dir, adaptersFile)}
}

// choicesPath is beside the file of the preferred adapter.
func choicesPath() string { return filepath.Join(filepath.Dir(adapterManager().State), choicesFile) }

func openAdapterSettings() { C.sys_open_adapter_settings() }

// enabledAdapters tells which adapters are not disabled, without PowerShell.
var enabledAdapters = func() (map[string]netadapters.Link, bool) {
	ok := true
	text := cText(64*1024, func(p *C.char, n C.int) { ok = C.net_enabled_adapters(p, n) == 0 })
	return netadapters.ParseLinks(text), ok
}

// watchAdapters runs in the protection program, also while protection is off. It
// speaks up while an adapter the user ticked is not disabled.
func (d *daemon) watchAdapters() {
	var w netadapters.Watcher
	path := filepath.Join(d.dir, choicesFile)
	// not over the messages of the start, which would replace this one
	time.Sleep(10 * time.Second)
	for ; ; time.Sleep(watchEvery) {
		watch := netadapters.LoadChoices(path).Watch
		var links map[string]netadapters.Link
		if len(watch) > 0 {
			var ok bool
			if links, ok = enabledAdapters(); !ok {
				continue
			}
		}
		notices, on := w.Check(watch, links, time.Now())
		d.watched.Store(&on)
		if len(notices) == 0 {
			continue
		}
		title, text := noticeText(notices)
		d.logf("watched adapter: %s", text)
		trayBalloon(title, text, true)
	}
}

// noticeText words one message about one or several adapters.
func noticeText(notices []netadapters.Notice) (title, text string) {
	var names []string
	connected := false
	for _, n := range notices {
		name := n.Name
		if n.Connected {
			name, connected = name+" (connected)", true
		}
		names = append(names, name)
	}
	title = "Network adapter is enabled"
	if connected {
		title = "Network adapter is active"
	}
	verb := " is enabled, not disabled."
	if len(names) > 1 {
		verb = " are enabled, not disabled."
	}
	return title, strings.Join(names, ", ") + verb + " You asked to be told: see “Network adapters”."
}

type adapterWindow struct {
	generation atomic.Int64 // of the open window; 0 while closed
	opens      atomic.Int64
	acting     atomic.Bool
	showHidden atomic.Bool

	choosing sync.Mutex // the file of choices; never held while drawing

	mu    sync.Mutex // one read or change at a time
	list  []netadapters.Adapter
	drawn string
}

var adapters = &adapterWindow{}

func (a *adapterWindow) status(text string) { C.gui_nic_status(wstr(text)) }

func (a *adapterWindow) opened() {
	g := a.opens.Add(1)
	a.generation.Store(g)
	a.showHidden.Store(false)
	go a.watch(g)
}

func (a *adapterWindow) closed() { a.generation.Store(0) }

// watch keeps the list current while this window is open.
func (a *adapterWindow) watch(g int64) {
	a.mu.Lock()
	a.drawn = ""
	a.mu.Unlock()
	a.status("Reading the adapters…")
	for first := true; a.generation.Load() == g; first = false {
		if !a.acting.Load() {
			if err := a.refresh(); err != nil {
				a.status(err.Error())
			} else if first {
				a.status("")
			}
		}
		time.Sleep(adaptersEvery)
	}
}

// refresh reads the adapters and draws them if something changed.
func (a *adapterWindow) refresh() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	list, err := adapterManager().List(context.Background())
	if err != nil {
		return err
	}
	a.list = list
	a.draw()
	return nil
}

// redraw shows the list again after the choices changed, without reading it.
func (a *adapterWindow) redraw() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.list != nil {
		a.draw()
	}
}

// draw sends the list to the window. The caller holds mu.
func (a *adapterWindow) draw() {
	show := a.showHidden.Load()
	text, hidden := adapterLines(a.list, a.choices(), show)
	flag := C.int(0)
	if adapterManager().Preference() != nil {
		flag = 1
	}
	if key := fmt.Sprint(flag, hidden, show, text); key != a.drawn {
		a.drawn = key
		C.gui_nic_list(flag, C.int(hidden), wstr(text))
	}
}

func (a *adapterWindow) choices() netadapters.Choices {
	a.choosing.Lock()
	defer a.choosing.Unlock()
	return netadapters.LoadChoices(choicesPath())
}

// choose changes the file of choices.
func (a *adapterWindow) choose(change func(*netadapters.Choices)) error {
	a.choosing.Lock()
	defer a.choosing.Unlock()
	c := netadapters.LoadChoices(choicesPath())
	change(&c)
	return c.Save(choicesPath())
}

// adapterLines is the form the window takes the list in. It also counts the
// hidden adapters. One that carries the Internet or the VPN is always listed.
func adapterLines(list []netadapters.Adapter, choices netadapters.Choices, showHidden bool) (string, int) {
	vpn := netadapters.VPNInUse(list)
	hidden := 0
	var b strings.Builder
	for _, x := range list {
		isHidden := choices.IsHidden(x.ID)
		if isHidden {
			hidden++
			if !showHidden && !x.Source && !x.VPN {
				continue
			}
		}
		flags := 0
		if x.State == netadapters.Disabled {
			flags |= C.UI_NIC_DISABLED
		}
		if x.Tunnel {
			flags |= C.UI_NIC_TUNNEL
		}
		if x.Preferred {
			flags |= C.UI_NIC_PREFERRED
		}
		if x.State != netadapters.NotPresent {
			flags |= C.UI_NIC_PRESENT
		}
		if x.Source || x.VPN {
			flags |= C.UI_NIC_KEEP
		}
		if choices.IsWatched(x.ID) {
			flags |= C.UI_NIC_WATCHED
		}
		internet := x.Internet(vpn)
		if isHidden {
			flags |= C.UI_NIC_HIDDEN
			if internet != "" {
				internet += ", "
			}
			internet += "hidden"
		}
		fmt.Fprintf(&b, "%s\t%d\t%s\t%s\t%s\t%s\n", x.ID, flags, clean(x.Name), clean(x.Device), x.State, internet)
	}
	return b.String(), hidden
}

// setShowHidden follows the box of the window.
func (a *adapterWindow) setShowHidden(on bool) {
	a.showHidden.Store(on)
	go a.redraw()
}

// hide takes the adapters out of the list, or brings them back. It is called on
// the window's thread, so that quick clicks are carried out in their order.
func (a *adapterWindow) hide(ids []string, on bool) {
	err := a.choose(func(c *netadapters.Choices) {
		for _, id := range ids {
			c.SetHidden(id, on)
		}
	})
	go func() {
		a.redraw()
		switch {
		case err != nil:
			a.status("Not saved: " + err.Error())
		case on:
			a.status("Hidden. Tick “Show hidden adapters” to see them again.")
		default:
			a.status("Shown in the list again.")
		}
	}()
}

// setWatched follows a Notify box. It is called on the window's thread; flags
// are those of the row.
func (a *adapterWindow) setWatched(id, name string, flags int, on bool) {
	err := a.choose(func(c *netadapters.Choices) { c.SetWatched(id, name, on) })
	go func() {
		a.redraw()
		switch {
		case err != nil:
			a.status("Not saved: " + err.Error())
		case !on:
			a.status("No more messages about " + name + ".")
		default:
			text := "You will be told whenever " + name + " is enabled."
			if flags&C.UI_NIC_DISABLED == 0 && flags&C.UI_NIC_PRESENT != 0 {
				text += " It is enabled now."
			}
			if _, err := callDaemon("ping", ""); err != nil {
				text += " Messages come from the program in the tray, which is not running."
			}
			a.status(text)
		}
	}()
}

func (a *adapterWindow) find(id string) (netadapters.Adapter, []netadapters.Adapter, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	x, ok := netadapters.Find(a.list, id)
	return x, slices.Clone(a.list), ok
}

func (a *adapterWindow) ask(text string) bool {
	return C.gui_nic_ask(wstr(text), C.UI_ASK_CAREFUL) != 0
}
func (a *adapterWindow) agree(text string) bool {
	return C.gui_nic_ask(wstr(text), C.UI_ASK_AGREE) != 0
}
func (a *adapterWindow) tell(text string) { C.gui_nic_ask(wstr(text), C.UI_ASK_TELL) }

// disableWarning says what turning x off would cost, or "" if nothing special.
func disableWarning(x netadapters.Adapter, list []netadapters.Adapter) string {
	switch {
	case x.Source:
		return x.Name + " is where your Internet comes from now.\n\nDisabling it disconnects you, unless another connection takes over."
	case x.VPN:
		return x.Name + " is the tunnel of your VPN.\n\nDisabling it disconnects the VPN; the kill switch then blocks the Internet."
	case x.Hardware:
		for _, other := range list {
			if other.ID != x.ID && other.Hardware && other.State != netadapters.Disabled && other.State != netadapters.NotPresent {
				return ""
			}
		}
		for _, other := range list {
			if other.ID != x.ID && other.Source {
				return ""
			}
		}
		return x.Name + " is the only network card that is enabled."
	}
	return ""
}

// act carries out one button of the window.
func (a *adapterWindow) act(action int, id string) {
	if !a.acting.CompareAndSwap(false, true) {
		return
	}
	C.gui_nic_busy(1)
	defer func() {
		a.acting.Store(false)
		if err := a.refresh(); err != nil {
			a.status(err.Error())
		}
		C.gui_nic_busy(0)
	}()
	m := adapterManager()
	ctx := context.Background()
	x, list, ok := a.find(id)
	if action != C.UI_NIC_AUTO && !ok {
		return
	}
	var done string
	var err error
	switch action {
	case C.UI_NIC_ENABLE:
		a.status("Enabling " + x.Name + "…")
		err, done = m.Enable(ctx, id), x.Name+" is enabled. Connecting can take a few seconds."
	case C.UI_NIC_DISABLE:
		if warning := disableWarning(x, list); warning != "" && !a.ask(warning+"\n\nDisable it?") {
			return
		}
		a.status("Disabling " + x.Name + "…")
		err, done = m.Disable(ctx, id), x.Name+" is disabled."
	case C.UI_NIC_PREFER:
		if !a.agree("Use " + x.Name + " for your Internet?\n\nWindows then takes the Internet from it whenever it can, also after a restart. " +
			"Your public address may change; the kill switch blocks until it is accepted.\n\n" +
			"“Automatic order” undoes this.") {
			return
		}
		a.status("Setting the priority of " + x.Name + "…")
		done, err = m.Prefer(ctx, id)
	case C.UI_NIC_AUTO:
		a.status("Giving the order back to Windows…")
		err, done = m.Automatic(ctx), "Windows chooses the order of the connections again."
	default:
		return
	}
	if err != nil {
		a.status("")
		a.tell(err.Error())
		return
	}
	a.status(done)
}
