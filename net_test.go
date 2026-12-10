package main

import (
	"net"
	"strings"
	"testing"
)

func TestShowIface(t *testing.T) {
	ni := &NetInfo{GW4If: "en7", GW6If: "utun4"}
	ifs := []Iface{
		{Name: "en0"}, {Name: "en7"}, {Name: "utun4"}, {Name: "utun9", Tailnet: true},
		{Name: "bridge0"}, {Name: "anpi0"}, {Name: "utun2"},
	}
	cases := []struct {
		v     bool
		globs []string
		want  string
	}{
		{want: "en0 en7 utun4 utun9"},                              // default routes, tailnet, en0
		{v: true, want: "en0 en7 utun4 utun9 bridge0 anpi0 utun2"}, // -v: all
		{globs: []string{"en*", "bridge?"}, want: "en0 en7 bridge0"},
		{v: true, globs: []string{"utun*"}, want: "utun4 utun9 utun2"}, // -i beats -v
		{globs: []string{"[bad"}, want: ""},                            // malformed glob matches nothing
	}
	for _, c := range cases {
		var got []string
		for _, i := range ifs {
			if showIface(i, ni, c.v, c.globs) {
				got = append(got, i.Name)
			}
		}
		if g := strings.Join(got, " "); g != c.want {
			t.Errorf("v=%v globs=%v: got %q, want %q", c.v, c.globs, g, c.want)
		}
	}
}

func TestLocallyAdministered(t *testing.T) {
	for s, want := range map[string]bool{
		"a4:83:e7:01:02:03": false, // vendor OUI
		"a6:83:e7:01:02:03": true,  // private Wi-Fi address
		"02:00:00:00:00:01": true,
		"03:00:00:00:00:01": true, // multicast + local: bit still set
		"fc:00:00:00:00:01": false,
	} {
		hw, err := net.ParseMAC(s)
		if err != nil {
			t.Fatal(err)
		}
		if got := locallyAdministered(hw); got != want {
			t.Errorf("%s: got %v, want %v", s, got, want)
		}
	}
	if locallyAdministered(nil) {
		t.Error("empty MAC must not be private")
	}
	if got := macNote(mustMAC(t, "a6:83:e7:01:02:03")); got != "mac a6:83:e7:01:02:03 private" {
		t.Errorf("macNote = %q", got)
	}
	if got := macNote(mustMAC(t, "a4:83:e7:01:02:03")); got != "mac a4:83:e7:01:02:03" {
		t.Errorf("macNote = %q", got)
	}
	if got := macNote(nil); got != "" {
		t.Errorf("macNote(nil) = %q", got)
	}
}

func mustMAC(t *testing.T, s string) net.HardwareAddr {
	hw, err := net.ParseMAC(s)
	if err != nil {
		t.Fatal(err)
	}
	return hw
}

func TestResolverClass(t *testing.T) {
	for s, want := range map[string]string{
		"127.0.0.1":          "stub",
		"::1":                "stub",
		"fd7a:115c:a1e0::53": "tailnet", // Tailscale v6 resolver, seen live in resolv.conf
		"100.100.100.100":    "tailnet",
		"100.64.0.1":         "tailnet",
		"100.128.0.1":        "os", // just outside 100.64/10
		"fd7a:115c:a1e1::53": "os", // just outside the /48
		"192.168.1.1":        "os",
		"2620:fe::fe":        "os",
		"fe80::1%en0":        "os",
		"not-an-ip.example":  "os",
	} {
		if got := resolverClass(s); got != want {
			t.Errorf("%s: got %q, want %q", s, got, want)
		}
	}
}
