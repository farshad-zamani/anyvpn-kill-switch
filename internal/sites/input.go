package sites

// Whatever form a site is typed or pasted in, it is turned into the domain the
// user means.

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

// Characters that come along when text is pasted, and look-alikes typed by
// keyboards of other languages.
var tidy = func() *strings.Replacer {
	var pairs []string
	// invisible: soft hyphen, zero width and direction marks, byte order mark
	for _, r := range []rune{0x00AD, 0x061C, 0x200B, 0x200C, 0x200D, 0x200E, 0x200F, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E,
		0x2060, 0x2066, 0x2067, 0x2068, 0x2069, 0xFEFF} {
		pairs = append(pairs, string(r), "")
	}
	for i := range 10 { // Persian and Arabic digits
		d := string(rune('0' + i))
		pairs = append(pairs, string(rune(0x06F0+i)), d, string(rune(0x0660+i)), d)
	}
	for _, dot := range []rune{0x3002, 0xFF0E, 0xFF61} { // other full stops
		pairs = append(pairs, string(dot), ".")
	}
	pairs = append(pairs, string(rune(0x00A0)), " ")
	return strings.NewReplacer(pairs...)
}()

var scheme = regexp.MustCompile(`^(view-source:)?((https?|ftp|wss?|mailto):/*|[a-z][a-z0-9+.-]*://)`)
var mobile = regexp.MustCompile(`^(www[0-9]*|m|mobile)\.`)

// Endings under which different owners have their own sites, so that the whole
// site is one label more.
var endings = func() map[string]bool {
	m := map[string]bool{}
	for _, s := range strings.Fields(`
		co.uk org.uk ac.uk gov.uk me.uk net.uk co.ir ac.ir org.ir net.ir gov.ir id.ir sch.ir
		com.au net.au org.au edu.au gov.au co.nz org.nz net.nz co.jp ne.jp or.jp ac.jp co.kr or.kr
		com.br net.br org.br gov.br com.ar com.mx com.co com.pe com.ve com.tr net.tr org.tr gov.tr
		co.in net.in org.in gov.in ac.in com.pk com.bd com.cn net.cn org.cn gov.cn com.hk com.tw
		com.sg com.my com.ph com.vn co.id co.th co.il co.za com.eg com.sa com.qa com.kw com.iq
		com.ua com.pl com.ru net.ru org.ru com.cy com.gr co.at or.at com.es org.es
		github.io gitlab.io blogspot.com wordpress.com herokuapp.com appspot.com azurewebsites.net
		cloudfront.net amazonaws.com vercel.app netlify.app pages.dev workers.dev web.app
		firebaseapp.com blogfa.com blog.ir mihanblog.com`) {
		m[s] = true
	}
	return m
}()

// Normalize turns one typed or pasted address into a domain name.
func Normalize(input string) (string, error) {
	given := strings.TrimSpace(tidy.Replace(input))
	s := strings.ToLower(given)
	s = strings.Trim(s, " \t\"'`<>()[]{}\u00ab\u00bb\u201c\u201d\u2018\u2019,;!?")
	s = strings.ReplaceAll(s, `\`, "/")
	s = scheme.ReplaceAllString(s, "")
	s = strings.TrimLeft(s, "/")
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndex(s, "@"); i >= 0 {
		s = s[i+1:]
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	s = strings.Trim(strings.TrimPrefix(s, "*"), ". ")
	bad := fmt.Errorf("%q is not a website address (for example google.com)", given)
	if s == "" {
		return "", bad
	}
	if _, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil {
		return "", errors.New(given + " is an IP address. A protected site is given by its name, for example google.com")
	}
	// www and the mobile names mean the site itself
	if rest := mobile.ReplaceAllString(s, ""); rest != s && strings.Contains(rest, ".") && !endings[rest] {
		s = rest
	}
	labels := strings.Split(s, ".")
	for i, l := range labels {
		if !plain(l) {
			encoded, err := punycode(l)
			if err != nil {
				return "", bad
			}
			labels[i] = encoded
		}
	}
	// a single word such as "google" is meant as google.com
	if len(labels) == 1 {
		if len(labels[0]) < 2 || slices.Contains([]string{"com", "net", "org", "ir", "www", "http", "https", "localhost"}, labels[0]) {
			return "", bad
		}
		labels = append(labels, "com")
	}
	s = strings.Join(labels, ".")
	if len(s) > 253 {
		return "", bad
	}
	for _, l := range labels {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return "", bad
		}
		for _, c := range l {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return "", bad
			}
		}
	}
	if strings.Trim(labels[len(labels)-1], "0123456789") == "" {
		return "", bad
	}
	return s, nil
}

// Parse reads one or several addresses, separated by spaces, new lines or commas
// of any language.
func Parse(input string) ([]string, error) {
	fields := strings.FieldsFunc(tidy.Replace(input), func(r rune) bool {
		return unicode.IsSpace(r) || r == ',' || r == ';' || r == '|' || r == 0x060C || r == 0x061B || r == 0x3001
	})
	var out []string
	for _, f := range fields {
		d, err := Normalize(f)
		if err != nil {
			return nil, err
		}
		if !slices.Contains(out, d) {
			out = append(out, d)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("type a website address, for example google.com")
	}
	return out, nil
}

// Whole is the whole site that domain belongs to: google.com for
// mail.google.com.
func Whole(domain string) string {
	l := strings.Split(domain, ".")
	n := len(l)
	if n <= 2 {
		return domain
	}
	if endings[l[n-2]+"."+l[n-1]] {
		return strings.Join(l[n-3:], ".")
	}
	return strings.Join(l[n-2:], ".")
}

// Add puts domain into list. covered is the entry that already includes it;
// otherwise entries it includes are dropped.
func Add(list []string, domain string) (next []string, covered string) {
	if d, ok := Match(domain, list); ok {
		return list, d
	}
	next = slices.DeleteFunc(slices.Clone(list), func(d string) bool { return under(d, domain) })
	next = append(next, domain)
	slices.Sort(next)
	return next, ""
}

func plain(s string) bool {
	return !slices.ContainsFunc([]rune(s), func(r rune) bool { return r > 127 })
}

// punycode is the ASCII form of an international label (RFC 3492).
func punycode(label string) (string, error) {
	runes := []rune(label)
	for _, r := range runes {
		if !(r < 128 || unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.IsMark(r)) {
			return "", errors.New("not a letter")
		}
	}
	var out []byte
	for _, r := range runes {
		if r < 128 {
			out = append(out, byte(r))
		}
	}
	basic := len(out)
	done := basic
	if basic > 0 {
		out = append(out, '-')
	}
	digit := func(d int) byte {
		if d < 26 {
			return byte('a' + d)
		}
		return byte('0' + d - 26)
	}
	n, delta, bias := rune(128), 0, 72
	for done < len(runes) {
		low := rune(unicode.MaxRune)
		for _, r := range runes {
			if r >= n && r < low {
				low = r
			}
		}
		delta += int(low-n) * (done + 1)
		n = low
		for _, r := range runes {
			if r < n {
				delta++
			}
			if r != n {
				continue
			}
			q := delta
			for k := 36; ; k += 36 {
				t := min(max(k-bias, 1), 26)
				if q < t {
					break
				}
				out = append(out, digit(t+(q-t)%(36-t)))
				q = (q - t) / (36 - t)
			}
			out = append(out, digit(q))
			bias = adapt(delta, done+1, done == basic)
			delta = 0
			done++
		}
		delta++
		n++
	}
	return "xn--" + string(out), nil
}

func adapt(delta, points int, first bool) int {
	if first {
		delta /= 700
	} else {
		delta /= 2
	}
	delta += delta / points
	k := 0
	for delta > ((36-1)*26)/2 {
		delta /= 36 - 1
		k += 36
	}
	return k + (36*delta)/(delta+38)
}
