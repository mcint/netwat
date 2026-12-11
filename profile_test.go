package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func ips(ts []target) string {
	var s []string
	for _, t := range ts {
		s = append(s, t.label+"="+t.ip+"/"+t.fam)
	}
	return strings.Join(s, " ")
}

func TestResolveProfile(t *testing.T) {
	defs := map[string]json.RawMessage{
		"home":  json.RawMessage(`{"extends":"quick","reach":["google=8.8.8.8","1.1.1.1","2620:fe::fe"],"dns":["9.9.9.11"]}`),
		"bare":  json.RawMessage(`{"reach":["192.0.2.1"]}`),
		"chain": json.RawMessage(`{"extends":"home","dns":["mine=2001:db8::53"]}`),
		"loopA": json.RawMessage(`{"extends":"loopB"}`),
		"loopB": json.RawMessage(`{"extends":"loopA"}`),
		"bad":   json.RawMessage(`{"reach":["not-an-ip"]}`),
		"typo":  json.RawMessage(`{"reach":["9.9.9.9"],"dsn":["1.1.1.1"]}`),
		"orph":  json.RawMessage(`{"extends":"nope"}`),
	}
	cases := []struct {
		name       string
		no6        bool
		defs       map[string]json.RawMessage
		reach, dns string
		err        string
	}{
		{name: "quick",
			reach: "quad9=9.9.9.9/4 quad9=2620:fe::fe/6",
			dns:   "quad9=9.9.9.9/4 quad9=2620:fe::fe/6"},
		{name: "quick", no6: true,
			reach: "quad9=9.9.9.9/4",
			dns:   "quad9=9.9.9.9/4"},
		{name: "all",
			reach: "quad9=9.9.9.9/4 quad9=149.112.112.112/4 cloudflare=1.1.1.1/4 google=8.8.8.8/4 " +
				"quad9=2620:fe::fe/6 cloudflare=2606:4700:4700::1111/6 google=2001:4860:4860::8888/6",
			dns: "quad9=9.9.9.9/4 quad9=149.112.112.112/4 cloudflare=1.1.1.1/4 google=8.8.8.8/4 " +
				"quad9=2620:fe::fe/6 cloudflare=2606:4700:4700::1111/6 google=2001:4860:4860::8888/6"},
		{name: "all", no6: true,
			reach: "quad9=9.9.9.9/4 quad9=149.112.112.112/4 cloudflare=1.1.1.1/4 google=8.8.8.8/4",
			dns:   "quad9=9.9.9.9/4 quad9=149.112.112.112/4 cloudflare=1.1.1.1/4 google=8.8.8.8/4"},
		// extends appends, dedupes by IP, infers label from known IPs, else the IP itself
		{name: "home", defs: defs,
			reach: "quad9=9.9.9.9/4 quad9=2620:fe::fe/6 google=8.8.8.8/4 cloudflare=1.1.1.1/4",
			dns:   "quad9=9.9.9.9/4 quad9=2620:fe::fe/6 9.9.9.11=9.9.9.11/4"},
		{name: "home", defs: defs, no6: true,
			reach: "quad9=9.9.9.9/4 google=8.8.8.8/4 cloudflare=1.1.1.1/4",
			dns:   "quad9=9.9.9.9/4 9.9.9.11=9.9.9.11/4"},
		{name: "chain", defs: defs,
			reach: "quad9=9.9.9.9/4 quad9=2620:fe::fe/6 google=8.8.8.8/4 cloudflare=1.1.1.1/4",
			dns:   "quad9=9.9.9.9/4 quad9=2620:fe::fe/6 9.9.9.11=9.9.9.11/4 mine=2001:db8::53/6"},
		// no extends: starts empty
		{name: "bare", defs: defs, reach: "192.0.2.1=192.0.2.1/4", dns: ""},
		// a config profile may redefine a built-in; extending its own name means the built-in
		{name: "quick", defs: map[string]json.RawMessage{"quick": json.RawMessage(`{"extends":"quick","reach":["8.8.4.4"]}`)},
			reach: "quad9=9.9.9.9/4 quad9=2620:fe::fe/6 google=8.8.4.4/4",
			dns:   "quad9=9.9.9.9/4 quad9=2620:fe::fe/6"},
		{name: "", reach: "quad9=9.9.9.9/4 quad9=2620:fe::fe/6", dns: "quad9=9.9.9.9/4 quad9=2620:fe::fe/6"},
		{name: "nosuch", defs: defs, err: `unknown profile "nosuch"`},
		{name: "loopA", defs: defs, err: "cycle"},
		{name: "bad", defs: defs, err: "not-an-ip"},
		{name: "typo", defs: defs, err: "dsn"},
		{name: "orph", defs: defs, err: `unknown profile "nope"`},
	}
	for _, c := range cases {
		p, err := resolveProfile(c.name, c.defs, c.no6)
		if c.err != "" {
			if err == nil || !strings.Contains(err.Error(), c.err) {
				t.Errorf("%s: err = %v, want containing %q", c.name, err, c.err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s no6=%v: %v", c.name, c.no6, err)
			continue
		}
		if got := ips(p.Reach); got != c.reach {
			t.Errorf("%s no6=%v reach:\n got  %s\n want %s", c.name, c.no6, got, c.reach)
		}
		if got := ips(p.DNS); got != c.dns {
			t.Errorf("%s no6=%v dns:\n got  %s\n want %s", c.name, c.no6, got, c.dns)
		}
	}
}

// Opts built without runCheck (tests, library use) still get a usable profile.
// all adds the dot and doh transports; quick adds none; a named profile
// inherits them through extends.
func TestProfileTransports(t *testing.T) {
	defs := map[string]json.RawMessage{
		"big":  json.RawMessage(`{"extends":"all","dns":["192.0.2.53"]}`),
		"home": json.RawMessage(`{"extends":"quick"}`),
	}
	for name, want := range map[string]string{"quick": "", "all": "dot doh", "big": "dot doh", "home": ""} {
		p, err := resolveProfile(name, defs, false)
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(p.Transports, " "); got != want {
			t.Errorf("%s: transports %q, want %q", name, got, want)
		}
	}
}

func TestOptsProfileFallback(t *testing.T) {
	if p := (&Opts{}).profile(); p == nil || len(p.Reach) != 2 {
		t.Fatalf("zero Opts profile = %+v, want quick", p)
	}
	if p := (&Opts{Profile: "all"}).profile(); len(p.Reach) != 7 {
		t.Fatalf("Opts{Profile: all} reach = %d targets, want 7", len(p.Reach))
	}
}
