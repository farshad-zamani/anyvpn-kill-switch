package detect

import "strings"

// PathSignature reduces a network snapshot to what decides where Internet
// traffic goes: the best adapters, their stable addresses and default routes.
// Other changes (unrelated adapters, route metrics) only trigger an IP check.
func PathSignature(fingerprint string) string {
	lines := strings.Split(fingerprint, "\n")
	best := map[string]bool{}
	for _, l := range lines {
		if f := strings.Fields(l); len(f) == 2 && f[0] == "best" {
			best[f[1]] = true
		}
	}
	var out []string
	for _, l := range lines {
		f := strings.Fields(l)
		switch {
		case len(f) == 2 && f[0] == "best":
			out = append(out, l)
		case len(f) == 3 && f[0] == "addr" && best[f[1]]:
			out = append(out, l)
		case len(f) == 5 && f[0] == "route" && best[f[1]] &&
			(strings.HasSuffix(f[2], "/0") || strings.HasSuffix(f[2], "/1")):
			out = append(out, strings.Join(f[:4], " "))
		}
	}
	return strings.Join(out, "\n")
}
