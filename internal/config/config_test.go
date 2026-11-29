package config

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"anyvpn/internal/policy"
)

func TestDefaultsRoundTrip(t *testing.T) {
	c, w := Parse("\ufeff" + Default().Render())
	if len(w) != 0 {
		t.Fatal(w)
	}
	if c.Interval != Default().Interval || len(c.Services4) != 6 || len(c.Sentinels) != 4 || c.LockAdapter != LockAuto || !c.Tripwire {
		t.Fatalf("%+v", c)
	}
}

func TestPolicyRoundTrip(t *testing.T) {
	c := Default()
	c.Follow = policy.FollowNetwork
	c.BlockCountry = []string{"XA", "XB"}
	c.TrustRanges = []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}
	c.BlockRanges = []netip.Prefix{netip.MustParsePrefix("198.51.100.7/32")}
	c.AutoResume = false
	c.Allow = []string{`C:\Program Files\Some VPN\vpn.exe`}
	got, w := Parse(c.Render())
	if len(w) != 0 {
		t.Fatal(w)
	}
	if got.Follow != c.Follow || strings.Join(got.BlockCountry, ",") != "XA,XB" || got.TrustRanges[0] != c.TrustRanges[0] ||
		got.BlockRanges[0] != c.BlockRanges[0] || got.AutoResume || got.Allow[0] != c.Allow[0] {
		t.Fatalf("%+v", got)
	}
}

func TestBadValuesAreReported(t *testing.T) {
	c, w := Parse("interval=0\nallow = \"C:\\a b\\v.exe\"\nallow_lan=yes\nblock_country = uk, Germany\ntrust_range = 1.0.0.0/2\nfollow=city")
	if len(w) != 5 {
		t.Fatal(w)
	}
	if c.Allow[0] != `C:\a b\v.exe` || len(c.BlockCountry) != 1 || c.BlockCountry[0] != "GB" || len(c.TrustRanges) != 0 {
		t.Fatal(c.Allow, c.BlockCountry, c.TrustRanges)
	}
}

func TestParseRange(t *testing.T) {
	for in, want := range map[string]string{
		"203.0.113.9":    "203.0.113.9/32",
		"203.0.113.9/24": "203.0.113.0/24",
		"2001:db8::/32":  "2001:db8::/32",
	} {
		p, err := ParseRange(in)
		if err != nil || p.String() != want {
			t.Error(in, p, err)
		}
	}
	for _, bad := range []string{"", "x", "0.0.0.0/0", "1.2.3.4/33", "::ffff:1.2.3.4/120"} {
		if _, err := ParseRange(bad); err == nil {
			t.Error("accepted", bad)
		}
	}
}

func TestAllowCountryAndGuard(t *testing.T) {
	c, warns := Parse("block_country = ru\nallow_country = de, nl ru\nguard = \"C:\\Apps\\a.exe\"\nguard = c:\\apps\\A.EXE\nguard = C:\\Apps\\b.exe\n")
	if !slices.Equal(c.AllowCountry, []string{"DE", "NL"}) {
		t.Fatal(c.AllowCountry)
	}
	if len(warns) != 1 || !strings.Contains(warns[0], "RU") {
		t.Fatal(warns)
	}
	if !slices.Equal(c.Guard, []string{`C:\Apps\a.exe`, `C:\Apps\b.exe`}) {
		t.Fatal(c.Guard)
	}
	if r := c.Rules(); !slices.Equal(r.AllowCountries, c.AllowCountry) {
		t.Fatal(r)
	}
	again, warns := Parse(c.Render())
	if len(warns) != 0 || !slices.Equal(again.AllowCountry, c.AllowCountry) || !slices.Equal(again.Guard, c.Guard) {
		t.Fatal(warns, again.AllowCountry, again.Guard)
	}
}

func TestProtectedSites(t *testing.T) {
	c, warns := Parse("site = https://www.Example.org/x\nsite = example.org, google.com\nsite = mail.google.com\nsite = 10.0.0.1\n")
	// any site can be protected, also one the checks use; a narrower entry adds nothing
	if !slices.Equal(c.Sites, []string{"example.org", "google.com"}) {
		t.Fatal(c.Sites)
	}
	if len(warns) != 1 {
		t.Fatal(warns)
	}
	again, warns := Parse(c.Render())
	if len(warns) != 0 || !slices.Equal(again.Sites, c.Sites) || !again.BrowserDNS {
		t.Fatal(warns, again.Sites)
	}
	if off, _ := Parse("browser_dns = false\n"); off.BrowserDNS {
		t.Fatal("browser_dns ignored")
	}
}

func TestUnixSettings(t *testing.T) {
	// the Windows file must not change when these are not used
	if s := Default().Render(); strings.Contains(s, "vpn_server") || strings.Contains(s, "autostart =") || strings.Contains(s, "ui_port") {
		t.Fatal(s)
	}
	c, warns := Parse("vpn_server = 203.0.113.5:51820\nvpn_server = [2001:db8::1]:1194\nvpn_server = de1.vpn.example.com:443\n" +
		"vpn_server = www.vpn.example.net\nautostart = true\nui_port = 5000\nvpn_server = nonsense\n")
	want := []string{"203.0.113.5", "2001:db8::1", "de1.vpn.example.com", "www.vpn.example.net"}
	if !slices.Equal(c.VPNServers, want) || !c.Autostart || c.UIPort != 5000 || len(warns) != 1 {
		t.Fatal(c.VPNServers, c.Autostart, c.UIPort, warns)
	}
	again, warns := Parse(c.Render())
	if len(warns) != 0 || !slices.Equal(again.VPNServers, want) || !again.Autostart || again.UIPort != 5000 {
		t.Fatal(warns, again.VPNServers)
	}
}
