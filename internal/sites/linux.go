package sites

// Browser policies on Linux, the counterpart of BrowserSettings: while sites are
// listed, browsers are kept on the system's name lookups.

import (
	"os"
	"path/filepath"
)

type linuxPolicy struct {
	browser string
	present []string // the browser is installed if one of these exists
	file    string
	content string
	shared  bool // the file is the browser's only one: written only if it does not exist
}

const chromiumPolicy = `{
  "DnsOverHttpsMode": "off",
  "BuiltInDnsClientEnabled": false
}
`

const firefoxPolicy = `{
  "policies": {
    "DNSOverHTTPS": { "Enabled": false, "Locked": true }
  }
}
`

func chromiumAt(browser, dir string, present ...string) linuxPolicy {
	return linuxPolicy{browser: browser, present: append(present, dir), file: dir + "/policies/managed/anyvpn.json", content: chromiumPolicy}
}

var linuxPolicies = []linuxPolicy{
	chromiumAt("Chrome", "/etc/opt/chrome", "/opt/google/chrome"),
	chromiumAt("Chromium", "/etc/chromium", "/usr/lib/chromium"),
	chromiumAt("Chromium", "/etc/chromium-browser", "/usr/lib/chromium-browser", "/snap/chromium"),
	chromiumAt("Edge", "/etc/opt/edge", "/opt/microsoft/msedge"),
	chromiumAt("Brave", "/etc/brave", "/opt/brave.com"),
	{browser: "Firefox", present: []string{"/etc/firefox", "/usr/lib/firefox", "/usr/lib64/firefox", "/snap/firefox"},
		file: "/etc/firefox/policies/policies.json", content: firefoxPolicy, shared: true},
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// EnforceLinux writes the policies of the installed browsers below root ("" for
// this system). added holds the files written earlier; remember is told a new
// one before it is written. conflicts names browsers with their own policy file.
func EnforceLinux(root string, added []string, remember func(file string)) (conflicts []string, err error) {
	done := map[string]bool{}
	for _, f := range added {
		done[f] = true
	}
	for _, p := range linuxPolicies {
		installed := false
		for _, d := range p.present {
			installed = installed || exists(root+d)
		}
		if !installed {
			continue
		}
		path := root + p.file
		if old, e := os.ReadFile(path); e == nil {
			if string(old) == p.content {
				continue
			}
			if p.shared {
				conflicts = append(conflicts, p.browser)
				continue
			}
		}
		if !done[p.file] {
			remember(p.file)
			done[p.file] = true
		}
		e := os.MkdirAll(filepath.Dir(path), 0o755)
		if e == nil {
			e = os.WriteFile(path, []byte(p.content), 0o644)
		}
		if e != nil && err == nil {
			err = e
		}
	}
	return conflicts, err
}

// ReleaseLinux removes the policy files written earlier that still hold what was
// written. It returns those that could not be removed.
func ReleaseLinux(root string, added []string) (left []string, err error) {
	for _, file := range added {
		for _, p := range linuxPolicies {
			if p.file != file {
				continue
			}
			path := root + p.file
			old, e := os.ReadFile(path)
			if e != nil || string(old) != p.content {
				break // gone, or changed since: not ours any more
			}
			if e := os.Remove(path); e != nil {
				left = append(left, file)
				if err == nil {
					err = e
				}
			}
			break
		}
	}
	return left, err
}
