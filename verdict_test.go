package main

import (
	"strings"
	"testing"
)

func TestVerdictNewPhases(t *testing.T) {
	o := &Opts{Sections: map[string]bool{"reach": true, "pub": true, "wifi": true, "arp": true}}
	rs := []Result{
		{Section: "reach", Kind: "tcp", Class: "internet", Fam: "4", Status: OK},
		{Section: "pub", Kind: "dns", Class: "cloudflare", Fam: "4", Status: Warn},
		{Section: "pub", Kind: "dns", Class: "opendns", Fam: "4", Status: OK},
		{Section: "pub", Kind: "dns", Fam: "6", Status: Skip},
		{Section: "wifi", Kind: "wifi", Name: "wifi", Status: Warn, Detail: "weak signal"},
	}
	v := verdict(rs, o)
	if v.facts["pub-v4"] != good || v.facts["pub-v6"] != skipped || v.facts["pub-agree"] != meh || v.facts["wifi"] != meh {
		t.Errorf("facts = %v", v.facts)
	}
	all := strings.Join(v.notes, "\n")
	for _, want := range []string{"disagree", "Wi-Fi"} {
		if !strings.Contains(all, want) {
			t.Errorf("notes missing %q: %v", want, v.notes)
		}
	}
	if v.exit != 1 {
		t.Errorf("exit = %d, want 1", v.exit)
	}
}

func TestWifiSlowSourceGate(t *testing.T) {
	for _, c := range []struct {
		prof string
		v    int
		want bool
	}{{"quick", 0, false}, {"quick", 1, true}, {"all", 0, true}, {"mine", 0, false}} {
		if got := wifiSlowSource(&Opts{Profile: c.prof, V: c.v}); got != c.want {
			t.Errorf("%s -v%d: %v", c.prof, c.v, got)
		}
	}
}

func TestVerdictPubFailsWhileOnline(t *testing.T) {
	o := &Opts{Sections: map[string]bool{"reach": true, "pub": true}}
	rs := []Result{
		{Section: "reach", Kind: "tcp", Class: "internet", Fam: "4", Status: OK},
		{Section: "pub", Kind: "dns", Class: "cloudflare", Fam: "4", Status: Fail},
	}
	v := verdict(rs, o)
	if v.facts["pub-v4"] != bad || !strings.Contains(strings.Join(v.notes, " "), "public IP") {
		t.Errorf("facts=%v notes=%v", v.facts, v.notes)
	}
}
