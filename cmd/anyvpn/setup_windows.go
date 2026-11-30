package main

/*
#include "native.h"
*/
import "C"

// Commands used by the installer and the uninstaller. They have no output; the
// installer reads the exit code.

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unsafe"
)

// Exit codes of setup-query and setup-stop: what was running.
const (
	setupNone = 0
	setupOn   = 10
	setupOff  = 11
)

// uninstallKey is where Windows keeps the installed version. The identifier is
// the AppId of installer/AnyVPNKillSwitch.iss.
const uninstallKey = `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{B6A1E5C4-3C7B-4E2A-9B64-5F0D2A1C8E73}_is1`

func setInstalledVersion(dir string) {
	C.sys_set_installed_version(wstr(uninstallKey), wstr(dir), wstr(version))
}

func setupQuery() int {
	r, err := call("ping", "")
	if errors.Is(err, errNotRunning) {
		return setupNone
	}
	if err == nil && r.Text == "off" {
		return setupOff
	}
	return setupOn // also versions that cannot tell
}

// daemonGone waits until no protection program answers any more.
func daemonGone(wait time.Duration) bool {
	for end := time.Now().Add(wait); ; time.Sleep(200 * time.Millisecond) {
		if _, err := call("ping", ""); errors.Is(err, errNotRunning) {
			return true
		}
		if time.Now().After(end) {
			return false
		}
	}
}

// setupStop ends every running copy before files are replaced. Block filters
// stay, so the Internet does not open while nothing is watching it. dir is where
// the program is going to be installed.
func setupStop(dir string) int {
	was := setupQuery()
	copies := otherCopies(false)
	if was != setupNone {
		r, err := call("handover", "")
		if err != nil || !r.OK || !daemonGone(5*time.Second) {
			// an older version: ending it leaves its block filters in place
			C.sys_end_pipe_server()
		}
	}
	otherCopies(true)
	importSettings(dir, copies)
	return was
}

// importSettings brings the settings of a portable copy along, so that blocked
// countries are not silently lost by installing.
func importSettings(dir string, copies []string) {
	if dir == "" {
		return
	}
	if _, err := os.Stat(filepath.Join(dir, "anyvpn.ini")); !os.IsNotExist(err) {
		return // already has settings
	}
	for _, exe := range copies {
		from := filepath.Dir(exe)
		if strings.EqualFold(from, dir) {
			continue
		}
		ini, err := os.ReadFile(filepath.Join(from, "anyvpn.ini"))
		if err != nil || os.MkdirAll(dir, 0o755) != nil {
			continue
		}
		os.WriteFile(filepath.Join(dir, "anyvpn.ini"), ini, 0o644)
		for _, name := range []string{"anyvpn-history.json", memoryFile, adaptersFile, choicesFile} {
			if b, err := os.ReadFile(filepath.Join(from, name)); err == nil {
				os.WriteFile(filepath.Join(dir, name), b, 0o644)
			}
		}
		return
	}
}

// setupFinish runs after the files are in place: it points the startup task at
// the new copy and starts what was running before.
func setupFinish(arg string) int {
	exe, err := os.Executable()
	if err != nil {
		return 1
	}
	failed := 0
	if autostartEnabled() && setAutostart(exe, true) != nil {
		failed = 1
	}
	args := ""
	switch was, _ := strconv.Atoi(arg); was {
	case setupOn:
		args = " --updated"
	case setupOff:
		args = " --standby"
	default:
		return failed
	}
	if err := spawn(`"`+exe+`" daemon`+args, false); err != nil {
		return 1
	}
	return failed
}

// removeAll takes out everything this program put into Windows: filters, also
// those of the protected programs, and the blocks of the protected sites.
func removeAll() error {
	if err := wfErr(C.wf_remove_all()); err != nil {
		return err
	}
	if err := removeSites(); err != nil {
		return err
	}
	var added, bad C.int
	return wfErr(C.wf_guard_set((**C.wchar_t)(unsafe.Pointer(nil)), 0, &added, &bad))
}

// stopRunning asks a running copy to end, forcing it if it does not.
func stopRunning() {
	if setupQuery() == setupNone {
		return
	}
	r, err := call("quit", "")
	if err != nil || !r.OK {
		call("stop", "") // versions before 1.2.0
	}
	if !daemonGone(5 * time.Second) {
		C.sys_end_pipe_server()
	}
}

func uninstall() int {
	stopRunning()
	otherCopies(true)
	code := 0
	if removeAll() != nil {
		code = 1
	}
	if setAutostart("", false) != nil {
		code = 1
	}
	restoreAdapterOrder()
	return code
}

// restoreAdapterOrder gives a preferred network adapter its own priority back.
// A disabled adapter stays disabled: that is a choice made in Windows.
func restoreAdapterOrder() {
	m := adapterManager()
	if m.Preference() == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	m.Automatic(ctx) // if it cannot, uninstalling goes on
	os.Remove(m.State)
}
