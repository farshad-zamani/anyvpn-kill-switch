package sites

import (
	"slices"
	"strings"
	"testing"
)

func TestEveryWayOfWritingASite(t *testing.T) {
	zwnj, rlm := string(rune(0x200C)), string(rune(0x200F))
	for in, want := range map[string]string{
		"google.com":                            "google.com",
		"www.google.com":                        "google.com",
		"https://www.google.com/":               "google.com",
		"http://google.com:8080/search?q=a#b":   "google.com",
		"  GOOGLE.COM.  ":                       "google.com",
		"//google.com/maps":                     "google.com",
		"https:google.com":                      "google.com",
		`https:\\www.google.com\mail`:           "google.com",
		"www2.google.com":                       "google.com",
		"m.youtube.com/watch?v=1":               "youtube.com",
		"https://mobile.twitter.com/x":          "twitter.com",
		"*.google.com":                          "google.com",
		".google.com":                           "google.com",
		"<https://google.com>":                  "google.com",
		`"google.com",`:                         "google.com",
		"(google.com)":                          "google.com",
		"user@google.com":                       "google.com",
		"mailto:someone@google.com":             "google.com",
		"view-source:https://google.com":        "google.com",
		"google":                                "google.com",
		rlm + "google" + zwnj + ".com" + rlm:    "google.com",
		"google" + string(rune(0x3002)) + "com": "google.com",
		"mail.google.com":                       "mail.google.com",
		"https://fa.wikipedia.org/wiki/%D8%A7":  "fa.wikipedia.org",
		"m.me":                                  "m.me",
		"example.co.uk":                         "example.co.uk",
		"www.example.co.ir/page":                "example.co.ir",
		"xn--mgba3a4f16a.ir":                    "xn--mgba3a4f16a.ir",
		string([]rune{0x0645, 0x062B, 0x0627, 0x0644}) + ".ir":              "xn--mgbh0fb.ir",
		"example." + string([]rune{0x0627, 0x06CC, 0x0631, 0x0627, 0x0646}): "example.xn--mgba3a4f16a",
		"b" + string(rune(0x00FC)) + "cher.de":                              "xn--bcher-kva.de",
		"https://M" + string(rune(0x00DC)) + "NCHEN.de":                     "xn--mnchen-3ya.de",
		"site" + string(rune(0x06F1)) + string(rune(0x06F2)) + ".com":       "site12.com",
	} {
		got, err := Normalize(in)
		if err != nil || got != want {
			t.Errorf("%q: got %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "   ", "https://", "com", "localhost", "1.2.3.4", "http://192.168.1.1/admin",
		"2001:db8::1", "[2001:db8::1]:443", "-a.com", "a..com", "example.123", "a.com'; rm -rf", "x",
		strings.Repeat("a", 70) + ".com", "exa$mple.com"} {
		if got, err := Normalize(bad); err == nil {
			t.Errorf("%q accepted as %q", bad, got)
		}
	}
}

func TestSeveralSitesAtOnce(t *testing.T) {
	comma := string(rune(0x060C)) // the Persian comma
	got, err := Parse("google.com, youtube" + comma + " https://www.google.com/x\n facebook.com;x.com")
	if err != nil || !slices.Equal(got, []string{"google.com", "youtube.com", "facebook.com", "x.com"}) {
		t.Fatal(got, err)
	}
	if _, err := Parse("google.com 10.0.0.1"); err == nil {
		t.Fatal("an address slipped in")
	}
	if _, err := Parse("  ,  "); err == nil {
		t.Fatal("empty")
	}
}

func TestWholeSite(t *testing.T) {
	for in, want := range map[string]string{
		"google.com": "google.com", "mail.google.com": "google.com", "a.b.c.google.com": "google.com",
		"example.co.uk": "example.co.uk", "shop.example.co.ir": "example.co.ir", "me.github.io": "me.github.io",
		"blog.me.github.io": "me.github.io", "fa.wikipedia.org": "wikipedia.org",
	} {
		if got := Whole(in); got != want {
			t.Errorf("%s: %s", in, got)
		}
	}
}

func TestAddSite(t *testing.T) {
	list, covered := Add(nil, "mail.google.com")
	if covered != "" || !slices.Equal(list, []string{"mail.google.com"}) {
		t.Fatal(list, covered)
	}
	list, _ = Add(list, "example.org")
	// the whole site replaces the narrower entry
	list, covered = Add(list, "google.com")
	if covered != "" || !slices.Equal(list, []string{"example.org", "google.com"}) {
		t.Fatal(list, covered)
	}
	same, covered := Add(list, "drive.google.com")
	if covered != "google.com" || !slices.Equal(same, list) {
		t.Fatal(same, covered)
	}
}
