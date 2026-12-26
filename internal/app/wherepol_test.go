package app

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/mcint/netcheck/internal/store"
)

func TestExpensiveIf(t *testing.T) {
	hotspot := "en0: flags=8863<UP,BROADCAST> mtu 1500 index 14\n\teflags=452048d0<ADV_REPORT,ARPLL,EXPENSIVE,NOACKPRI>\n"
	if !expensiveIf(hotspot) {
		t.Error("hotspot not recognised")
	}
	for _, s := range []string{"", strings.Replace(hotspot, "EXPENSIVE,", "", 1), "\tagent desc:\"EXPENSIVE\"\n"} {
		if expensiveIf(s) {
			t.Errorf("false positive: %q", s)
		}
	}
}

func fixAt(lat float64, ago time.Duration) fixNote {
	return fixNote{locFix: locFix{Lat: lat, Lon: -122, Acc: 30}, At: time.Now().Add(-ago)}
}

func TestTravels(t *testing.T) {
	yes, no := true, false
	for name, c := range map[string]struct {
		fp   netFP
		k    *knownNet
		want bool
	}{
		"home router":       {homeFP(), nil, false},
		"iphone range":      {netFP{LAN: iphoneLAN}, nil, true},
		"macOS mark":        {netFP{Metered: true}, nil, true},
		"you said it stays": {netFP{Metered: true, LAN: iphoneLAN}, &knownNet{Moves: &no}, false},
		"you said it moves": {homeFP(), &knownNet{Moves: &yes}, true},
		"fixes far apart":   {homeFP(), &knownNet{Fixes: []fixNote{fixAt(37.80, 0), fixAt(37.70, time.Hour)}}, true},
		"fixes close by":    {homeFP(), &knownNet{Fixes: []fixNote{fixAt(37.8001, 0), fixAt(37.80, time.Hour)}}, false},
	} {
		if got, why := travels(c.fp, c.k); got != c.want {
			t.Errorf("%s: %v (%s)", name, got, why)
		}
	}
}

func TestAskWhere(t *testing.T) {
	now := time.Now()
	ago := func(d time.Duration) time.Time { return now.Add(-d) }
	base := whereCtx{Full: true, TTY: true, Online: true, Now: now}
	with := func(f func(*whereCtx)) whereCtx { c := base; f(&c); return c }
	hot := func(last time.Duration, stayed int, woke time.Duration) whereCtx {
		return with(func(c *whereCtx) { c.Travel, c.Last, c.Stayed, c.Woke = true, ago(last), stayed, ago(woke) })
	}
	for name, c := range map[string]struct {
		policy string
		c      whereCtx
		want   bool
	}{
		"never":                        {"never", base, false},
		"new network":                  {"auto", base, true},
		"new network, policy new":      {"new", base, true},
		"known network":                {"auto", with(func(c *whereCtx) { c.HasFix = true }), false},
		"known network, always":        {"always", with(func(c *whereCtx) { c.HasFix = true }), true},
		"declined an hour ago":         {"auto", with(func(c *whereCtx) { c.Last = ago(time.Hour) }), false},
		"declined two days ago":        {"auto", with(func(c *whereCtx) { c.Last = ago(48 * time.Hour) }), true},
		"broken internet":              {"always", with(func(c *whereCtx) { c.Online = false }), false},
		"cron or a pipe":               {"always", with(func(c *whereCtx) { c.TTY = false }), false},
		"one phase":                    {"auto", with(func(c *whereCtx) { c.Full = false }), false},
		"hotspot, first time":          {"auto", with(func(c *whereCtx) { c.Travel = true }), true},
		"hotspot, policy new":          {"new", with(func(c *whereCtx) { c.Travel = true }), false},
		"hotspot, minutes ago":         {"auto", hot(10*time.Minute, 0, 5*time.Minute), false},
		"hotspot, slept since":         {"auto", hot(2*time.Hour, 0, time.Hour), true},
		"hotspot, awake since":         {"auto", hot(2*time.Hour, 0, 3*time.Hour), false},
		"hotspot, half a day":          {"auto", hot(13*time.Hour, 0, 20*time.Hour), true},
		"learned: stayed put 3 times":  {"auto", hot(2*time.Hour, 3, time.Hour), false},
		"learned, but long enough ago": {"auto", hot(5*time.Hour, 3, time.Hour), true},
		"learning has a ceiling":       {"auto", hot(25*time.Hour, 500, time.Hour), true},
	} {
		if got, why := askWhere(c.policy, c.c); got != c.want {
			t.Errorf("%s: %v (%s)", name, got, why)
		}
	}
}

func TestStayed(t *testing.T) {
	failed := fixNote{locFix: locFix{Err: "skipped"}}
	if n := stayed([]fixNote{fixAt(37.8001, 0), failed, fixAt(37.80, 1), fixAt(37.80, 2), fixAt(37.70, 3)}); n != 2 {
		t.Errorf("stayed = %d, want 2: failures don't count, the move ends it", n)
	}
	if n := stayed([]fixNote{fixAt(37.9, 0), fixAt(37.8, 1), fixAt(37.8, 2)}); n != 0 {
		t.Errorf("just moved: %d, want 0", n)
	}
}

// On a hotspot the location belongs to the moment and its +tag, never to the network.
func TestWhereOnHotspot(t *testing.T) {
	isolate(t)
	phone := netFP{MAC: "02:00:00:00:00:64", LAN: iphoneLAN, GW: "172.20.10.1"}
	at(t, phone)
	fakeWhere(t, `echo '{"lat":37.83,"lon":-122.29,"acc":40}'`)
	if out := mustPlace(t, "+ikea", "--where"); !strings.Contains(out, "37.83000,-122.29000") || !strings.Contains(out, "travels") {
		t.Errorf("tag with a fix: %s", out)
	}
	mustPlace(t, "save", "phone", "--where")
	if out := mustPlace(t, "--json"); strings.Contains(out, `"lat":37.83,"lon":-122.29,"mac"`) || !strings.Contains(out, `"travels":true`) {
		t.Errorf("the hotspot must not own the location: %s", out)
	}
	// later, on another network at the same spot: recognised by the tag
	at(t, officeFP())
	if out, _ := placeOut(t, "--where"); !strings.Contains(out, "near +ikea") || !strings.Contains(out, "saved with this network") {
		t.Errorf("near a tagged spot: %s", out)
	}
	// the same network far away later: keep the first location, and learn that it travels
	fakeWhere(t, `echo '{"lat":40.70,"lon":-74.00,"acc":40}'`)
	if out, _ := placeOut(t, "--where"); !strings.Contains(out, "travels") {
		t.Errorf("a network that moved: %s", out)
	}
	if out, _ := placeOut(t, "-v"); !strings.Contains(out, "37.83000") || !strings.Contains(out, "far apart") {
		t.Errorf("after moving:\n%s", out)
	}
	mustPlace(t, "save", "office", "--stays")
	if out := mustPlace(t, "-v"); strings.Contains(out, "far apart") {
		t.Errorf("--stays overrides the guess:\n%s", out)
	}
	if _, code := placeOut(t, "save", "office", "--stays", "--moves"); code != 3 {
		t.Errorf("--stays --moves: exit %d, want 3", code)
	}
}

func TestWhereRunQuietCases(t *testing.T) {
	isolate(t)
	fakeWhere(t, `echo asked >> "$HOME/asked"; echo '{"lat":1,"lon":1,"acc":5}'`)
	s, err := loadSettings("/nonexistent", noEnv)
	if err != nil {
		t.Fatal(err)
	}
	ni := &NetInfo{GW4: "192.168.1.1", GW4If: "en0", GWMAC: macHome, Ifaces: []Iface{{Name: "en0", Addrs: []string{"192.168.1.9/24"}}}}
	online := Verdict{facts: map[string]tri{"v4": good}}
	asked := func() bool { _, err := os.Stat(os.Getenv("HOME") + "/asked"); return err == nil }
	run := func(policy string, set *Settings) string {
		var b bytes.Buffer
		whereRun(context.Background(), &b, &Opts{Where: policy, Settings: set, Phases: phaseOrder, Raw: &rawLog{}}, ni, online, false)
		return b.String()
	}
	old := atTerminal
	defer func() { atTerminal = old }()
	atTerminal = func() bool { return false }
	// without a terminal no policy may prompt, not even always
	for _, p := range []string{"auto", "new", "always", "never"} {
		if out := run(p, s); out != "" || asked() {
			t.Errorf("policy %s without a terminal: asked=%v %q", p, asked(), out)
		}
	}
	atTerminal = func() bool { return true }
	if out := run("never", s); out != "" || asked() {
		t.Errorf("never: %q", out)
	}
	if out := run("auto", s); !asked() || !strings.Contains(out, "new network") {
		t.Errorf("auto on a new network: %q", out)
	}
	if out := run("auto", s); out != "" {
		t.Errorf("auto asks once per network: %q", out)
	}
	atTerminal = func() bool { return false }
	// --where on the command line is an explicit request
	s.SetFlag("where", "always")
	if out := run("always", s); !asked() || !strings.Contains(out, "saved with this network") {
		t.Errorf("explicit --where: %q", out)
	}
}

// Forgetting a tag or a name also forgets where it was.
func TestForgetDropsLocations(t *testing.T) {
	_, db := isolate(t)
	phone := netFP{MAC: "02:00:00:00:00:64", LAN: iphoneLAN, GW: "172.20.10.1"}
	at(t, phone)
	fakeWhere(t, `echo '{"lat":37.83,"lon":-122.29,"acc":40,"ssid":"TestNet"}'`)
	mustPlace(t, "+ikea", "--where")
	mustPlace(t, "+Ikea", "+lunch", "--where")
	at(t, homeFP())
	mustPlace(t, "save", "home", "--where")
	coords := func() (n int64) {
		s, err := openHistory(db)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		for _, q := range []string{"SELECT count(*) AS n FROM fixes WHERE lat IS NOT NULL OR lon IS NOT NULL OR ssid <> ''",
			"SELECT count(*) AS n FROM nets WHERE lat IS NOT NULL OR lon IS NOT NULL OR ssid <> ''"} {
			rows, err := s.Query(q)
			if err != nil {
				t.Fatal(err)
			}
			n += store.Int(rows[0]["n"])
		}
		return n
	}
	if n := coords(); n != 4 { // three fixes, one saved with home
		t.Fatalf("stored locations: %d, want 4", n)
	}
	mustPlace(t, "forget", "+IKEA")
	if n := coords(); n != 3 { // the one that was also +lunch keeps its place, under that tag only
		t.Errorf("after forget +ikea: %d locations, want 3", n)
	}
	if out := mustPlace(t, "forget", "+lunch"); coords() != 2 {
		t.Errorf("after forget +lunch: %d locations, want 2: %s", coords(), out)
	}
	mustPlace(t, "forget", "home")
	if n := coords(); n != 0 {
		t.Errorf("after forget home: %d locations, want 0", n)
	}
	if out, _ := placeOut(t, "--where"); strings.Contains(out, "near") {
		t.Errorf("a forgotten spot must not come back: %s", out)
	}
}

// On a network that stays put, a tagged fix is also saved with the network.
// Forgetting the tag takes that copy too, unless the network has a name to keep it.
func TestForgetTagDropsNetworkCopy(t *testing.T) {
	isolate(t)
	fakeWhere(t, `echo '{"lat":37.831234567890123,"lon":-122.29,"acc":40,"ssid":"TestNet"}'`)
	at(t, homeFP())
	mustPlace(t, "+friend", "--where")
	at(t, officeFP())
	mustPlace(t, "save", "office")
	mustPlace(t, "+friend", "--where")
	out := mustPlace(t, "forget", "+friend")
	if !strings.Contains(out, "office still has") {
		t.Errorf("a kept copy must be mentioned: %s", out)
	}
	if got := mustPlace(t, "--json"); !strings.Contains(got, `"lat":37.83`) {
		t.Errorf("the named network keeps its location: %s", got)
	}
	at(t, homeFP())
	if got, _ := placeOut(t, "--json"); strings.Contains(got, "37.83") || strings.Contains(got, "TestNet") {
		t.Errorf("the unnamed network must not keep the copy: %s", got)
	}
	mustPlace(t, "forget", "office")
	at(t, officeFP())
	if got, _ := placeOut(t, "--json"); strings.Contains(got, "37.83") {
		t.Errorf("forgetting the name drops the rest: %s", got)
	}
}
