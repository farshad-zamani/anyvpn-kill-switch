package guard

import (
	"slices"
	"strings"
	"testing"
)

type disk []string // the files there are

func (d disk) Names(dir string) []string {
	var out []string
	for _, f := range d {
		if rest, ok := strings.CutPrefix(strings.ToLower(f), strings.ToLower(dir)); ok {
			name, _, _ := strings.Cut(f[len(f)-len(rest):], `\`)
			if !slices.Contains(out, name) {
				out = append(out, name)
			}
		}
	}
	return out
}

func (d disk) Exists(file string) bool {
	return slices.ContainsFunc(d, func(f string) bool { return strings.EqualFold(f, file) })
}

func TestSuccessor(t *testing.T) {
	ext := `C:\Users\me\.vscode\extensions\`
	old := ext + `vendor.tool-2.1.9-win32-x64\resources\bin\tool.exe`
	next := ext + `vendor.tool-2.1.10-win32-x64\resources\bin\tool.exe`
	older := ext + `vendor.tool-2.0.99-win32-x64\resources\bin\tool.exe`
	other := ext + `vendor.other-9.9.9-win32-x64\resources\bin\tool.exe`

	for _, c := range []struct {
		name string
		disk disk
		path string
		gone bool
		want string
	}{
		{"newer beside the old one", disk{old, older, next, other}, old, false, next},
		{"only older ones beside it", disk{old, older}, old, false, ""},
		{"gone, replaced by newer", disk{next, older}, old, true, next},
		{"gone, rolled back", disk{older}, old, true, older},
		{"gone, nothing like it", disk{other}, old, true, ""},
		{"a folder that is only a version", disk{`C:\App\Application\131.0.1.2\helper.exe`},
			`C:\App\Application\130.0.9.9\helper.exe`, true, `C:\App\Application\131.0.1.2\helper.exe`},
		{"a versioned file name", disk{`D:\tools\agent-3.2.exe`}, `D:\tools\agent-3.1.exe`, true, `D:\tools\agent-3.2.exe`},
		{"no version at all", disk{`C:\Program Files\App2\app.exe`}, `C:\Program Files\App\app.exe`, true, ""},
		{"x64 and Python311 are not versions", disk{`C:\Python312\python.exe`}, `C:\Python311\python.exe`, true, ""},
		{"new folder without the program", disk{`C:\D\app-1.0.10\readme.txt`, `C:\D\app-1.0.9\a.exe`}, `C:\D\app-1.0.9\a.exe`, false, ""},
	} {
		if got := Successor(c.path, c.gone, c.disk); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}
