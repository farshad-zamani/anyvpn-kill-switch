package guard

// Many programs install each version into its own folder (app-1.0.9, then
// app-1.0.10), often leaving the old one for a while. A block bound to the old
// file would silently stop protecting. Successor finds the new copy.

import (
	"regexp"
	"strconv"
	"strings"
)

// A version number has at least one dot: "x64" and "Python311" are not versions.
var version = regexp.MustCompile(`\d+(\.\d+)+`)

// FS is what Successor needs to know about the disk.
type FS interface {
	Names(dir string) []string // names of the entries in dir
	Exists(file string) bool
}

func numbers(v string) []int {
	var out []int
	for _, s := range strings.Split(v, ".") {
		n, _ := strconv.Atoi(s)
		out = append(out, n)
	}
	return out
}

func newer(a, b []int) bool {
	for i := 0; i < max(len(a), len(b)); i++ {
		var x, y int
		if i < len(a) {
			x = a[i]
		}
		if i < len(b) {
			y = b[i]
		}
		if x != y {
			return x > y
		}
	}
	return false
}

// Successor returns the newest copy of the Windows path under a folder (or file
// name) that differs only in its version number, or "". With gone, the old file
// is not there any more and any version will do; otherwise only newer ones.
func Successor(path string, gone bool, fs FS) string {
	parts := strings.Split(path, `\`)
	best, bestVersion := "", []int(nil)
	for i := 1; i < len(parts); i++ {
		at := version.FindStringIndex(parts[i])
		if at == nil {
			continue
		}
		before, after := parts[i][:at[0]], parts[i][at[1]:]
		old := numbers(parts[i][at[0]:at[1]])
		same, err := regexp.Compile(`(?i)^` + regexp.QuoteMeta(before) + `(\d+(?:\.\d+)+)` + regexp.QuoteMeta(after) + `$`)
		if err != nil {
			continue
		}
		parent := strings.Join(parts[:i], `\`)
		for _, name := range fs.Names(parent + `\`) {
			m := same.FindStringSubmatch(name)
			if m == nil || strings.EqualFold(name, parts[i]) {
				continue
			}
			v := numbers(m[1])
			if !gone && !newer(v, old) {
				continue
			}
			candidate := strings.Join(append([]string{parent, name}, parts[i+1:]...), `\`)
			if (best == "" || newer(v, bestVersion)) && fs.Exists(candidate) {
				best, bestVersion = candidate, v
			}
		}
		if best != "" {
			return best
		}
	}
	return best
}
