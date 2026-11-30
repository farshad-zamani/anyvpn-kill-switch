package netadapters

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

func id(n int) string {
	return "{00000000-0000-0000-0000-" + strings.Repeat("0", 11) + strconv.Itoa(n) + "}"
}

type nic struct {
	n        int
	name     string
	status   string
	admin    int
	media    int
	kind     int
	hardware bool
}

type route struct {
	n      int
	prefix string
	metric int
}

// windows is a computer in memory that answers the scripts.
type windows struct {
	nics      []nic
	routes    []route
	metrics   map[int]*Metric // IPv4 metric by adapter
	scripts   []string
	vpnByRank bool // the VPN here wins by metric only, not by split routes
	temporary bool
	fail      error
}

var setMetric = regexp.MustCompile(`InterfaceIndex=(\d+);AddressFamily='IPv4'\};Set-NetIPInterface @p (-AutomaticMetric Enabled|-AutomaticMetric Disabled -InterfaceMetric (\d+))`)

func (w *windows) run(_ context.Context, script string) ([]byte, error) {
	w.scripts = append(w.scripts, script)
	if w.fail != nil {
		return nil, w.fail
	}
	if m := setMetric.FindStringSubmatch(script); m != nil {
		n, _ := strconv.Atoi(m[1])
		if m[3] == "" {
			w.metrics[n] = &Metric{25, true}
		} else {
			v, _ := strconv.Atoi(m[3])
			w.metrics[n] = &Metric{v, false}
		}
		if w.temporary {
			return []byte("temporary"), nil
		}
		return nil, nil
	}
	if !strings.Contains(script, "ConvertTo-Json") {
		return nil, nil
	}
	var out struct {
		Adapters   []map[string]any `json:"adapters"`
		Routes     []map[string]any `json:"routes"`
		Interfaces []map[string]any `json:"interfaces"`
	}
	for _, a := range w.nics {
		out.Adapters = append(out.Adapters, map[string]any{"id": id(a.n), "name": a.name, "device": a.name + " device",
			"index": a.n, "status": a.status, "admin": a.admin, "media": a.media, "type": a.kind, "hardware": a.hardware})
	}
	for _, r := range w.routes {
		out.Routes = append(out.Routes, map[string]any{"index": r.n, "prefix": r.prefix, "metric": r.metric})
	}
	for n, m := range w.metrics {
		out.Interfaces = append(out.Interfaces, map[string]any{"index": n, "v6": false, "metric": m.Value, "auto": m.Auto})
	}
	b, err := json.Marshal(out)
	return append([]byte("\ufeff"), b...), err
}

// A computer with a VPN over a cable, an idle Wi-Fi, a disabled second card and
// virtual adapters.
func computer() *windows {
	return &windows{
		nics: []nic{
			{1, "Local Area Connection 10", "Disconnected", 1, 2, 53, false},
			{2, "Local Area Connection 2", "Disconnected", 1, 2, 53, false},
			{3, "Wi-Fi", "Up", 1, 1, 71, true},
			{4, "Ethernet", "Up", 1, 1, 6, true},
			{5, "Ethernet 2", "Disabled", 2, 0, 6, true},
			{6, "Tunnel", "Up", 1, 1, 53, false},
			{7, "vEthernet", "Up", 1, 1, 6, false},
		},
		routes:  []route{{4, "0.0.0.0/0", 0}, {3, "0.0.0.0/0", 0}, {6, "0.0.0.0/1", 256}, {6, "128.0.0.0/1", 256}},
		metrics: map[int]*Metric{3: {35, true}, 4: {25, true}, 6: {1, false}, 7: {15, true}},
	}
}

func manager(t *testing.T, w *windows) Manager {
	return Manager{Run: w.run, State: filepath.Join(t.TempDir(), "adapters.json")}
}

func TestWhereTheInternetComesFrom(t *testing.T) {
	m := manager(t, computer())
	list, err := m.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, a := range list {
		names = append(names, a.Name+"|"+a.State+"|"+a.Internet(VPNInUse(list)))
	}
	want := []string{
		"Ethernet|Connected|In use (carries the VPN)",
		"Tunnel|Connected|VPN tunnel",
		"Wi-Fi|Connected|Available",
		"Ethernet 2|Disabled|",
		"vEthernet|Connected|",
		"Local Area Connection 2|Not connected|",
		"Local Area Connection 10|Not connected|",
	}
	if strings.Join(names, "\n") != strings.Join(want, "\n") {
		t.Fatalf("got\n%s", strings.Join(names, "\n"))
	}
}

func TestWithoutVPNAndWithATunnelThatDoesNotWin(t *testing.T) {
	w := computer()
	w.routes = []route{{4, "0.0.0.0/0", 0}, {6, "0.0.0.0/0", 500}}
	list, err := manager(t, w).List(context.Background())
	if err != nil || VPNInUse(list) || list[0].Name != "Ethernet" || list[0].Internet(false) != "In use" {
		t.Fatal(list, err)
	}
}

func TestPreferAndGiveBack(t *testing.T) {
	w := computer()
	m := manager(t, w)
	ctx := context.Background()
	note, err := m.Prefer(ctx, id(3))
	if err != nil || !strings.Contains(note, "prefers Wi-Fi") {
		t.Fatal(note, err)
	}
	if got := *w.metrics[3]; got != (Metric{PreferMetric, false}) {
		t.Fatal(got)
	}
	list, _ := m.List(ctx)
	if list[0].Name != "Wi-Fi" || !list[0].Preferred || !list[0].Source || !VPNInUse(list) {
		t.Fatal(list[0])
	}
	// both stores, so that it survives a restart
	last := w.scripts[len(w.scripts)-3]
	if !strings.Contains(last, "-PolicyStore PersistentStore") {
		t.Fatal(last)
	}
	// preferring another one gives the first its own back
	if _, err := m.Prefer(ctx, id(4)); err != nil {
		t.Fatal(err)
	}
	if got := *w.metrics[3]; !got.Auto {
		t.Fatal("Wi-Fi kept the priority", got)
	}
	if err := m.Automatic(ctx); err != nil || !w.metrics[4].Auto {
		t.Fatal(err, w.metrics[4])
	}
	if m.Preference() != nil {
		t.Fatal("still remembered")
	}
	if err := m.Automatic(ctx); err != nil {
		t.Fatal("nothing to give back is not a failure:", err)
	}
}

func TestAPriorityNeverGoesAroundTheVPN(t *testing.T) {
	// a VPN that wins only because its metric is low enough
	w := computer()
	w.routes = []route{{4, "0.0.0.0/0", 0}, {3, "0.0.0.0/0", 0}, {6, "0.0.0.0/0", 0}}
	w.metrics[6] = &Metric{20, false}
	m := manager(t, w)
	_, err := m.Prefer(context.Background(), id(3))
	if err == nil || !strings.Contains(err.Error(), "bypassed") {
		t.Fatal(err)
	}
	if !w.metrics[3].Auto || m.Preference() != nil {
		t.Fatal("the change was not undone")
	}
}

func TestRefusedChoices(t *testing.T) {
	w := computer()
	m := manager(t, w)
	ctx := context.Background()
	for n, why := range map[int]string{6: "VPN tunnel", 5: "enable it first", 9: "not there"} {
		if _, err := m.Prefer(ctx, id(n)); err == nil || !strings.Contains(err.Error(), why) {
			t.Fatal(n, err)
		}
	}
	for _, bad := range []string{"", "Ethernet", "{x}", id(3) + "'; Remove-Item C:\\ -Recurse #"} {
		before := len(w.scripts)
		if m.Disable(ctx, bad) == nil || m.Enable(ctx, bad) == nil || len(w.scripts) != before {
			t.Fatal("a script was run for", bad)
		}
		if _, err := m.Prefer(ctx, bad); err == nil {
			t.Fatal(bad)
		}
	}
}

func TestEnableDisableAndFailures(t *testing.T) {
	w := computer()
	m := manager(t, w)
	ctx := context.Background()
	if err := m.Disable(ctx, id(3)); err != nil {
		t.Fatal(err)
	}
	if s := w.scripts[0]; !strings.Contains(s, "Disable-NetAdapter -Confirm:$false") || !strings.Contains(s, "'"+id(3)+"'") {
		t.Fatal(s)
	}
	if err := m.Enable(ctx, id(5)); err != nil || !strings.Contains(w.scripts[1], "Enable-NetAdapter") {
		t.Fatal(err)
	}
	// no script has a double quote: it would not survive the command line
	for _, s := range append(w.scripts, ListScript(), metricScript(4, &Metric{Auto: true}, &Metric{Value: 10})) {
		if strings.Contains(s, `"`) {
			t.Fatal(s)
		}
	}
	w.fail = errors.New("Access is denied.")
	if err := m.Enable(ctx, id(5)); err == nil || err.Error() != "Access is denied." {
		t.Fatal(err)
	}
	if _, err := Parse([]byte("nonsense")); err == nil {
		t.Fatal("nonsense accepted")
	}
}

func TestTemporaryChoiceIsSaid(t *testing.T) {
	w := computer()
	w.temporary = true
	note, err := manager(t, w).Prefer(context.Background(), id(3))
	if err != nil || !strings.Contains(note, "until Windows restarts") {
		t.Fatal(note, err)
	}
}

func TestDamagedPreferenceFile(t *testing.T) {
	m := manager(t, computer())
	os.WriteFile(m.State, []byte(`{"id":"x'; evil"}`), 0o600)
	if m.Preference() != nil {
		t.Fatal("accepted")
	}
	if err := m.Automatic(context.Background()); err != nil {
		t.Fatal(err)
	}
}
