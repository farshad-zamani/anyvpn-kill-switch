package geo

import (
	"slices"
	"strings"
)

// Country is a code and its English name.
type Country struct {
	Code string
	Name string
}

// CountryName returns the English name of a two letter code, or the code itself.
func CountryName(code string) string {
	if n, ok := countryNames[code]; ok {
		return n
	}
	return code
}

// Countries lists every country, sorted by name.
func Countries() []Country {
	out := make([]Country, 0, len(countryNames))
	for c, n := range countryNames {
		out = append(out, Country{c, n})
	}
	slices.SortFunc(out, func(a, b Country) int { return strings.Compare(a.Name, b.Name) })
	return out
}
