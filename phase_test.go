package main

import (
	"reflect"
	"strings"
	"testing"
)

func TestParsePhases(t *testing.T) {
	cases := []struct {
		tok  string
		want string // comma list, or "!" prefix for error, "-" for not-a-phase-token
	}{
		{"dns", "dns"},
		{"reach,dns", "reach,dns"},
		{"dns,reach", "reach,dns"}, // canonical order, not token order
		{"..pub", "reach,dns,pub"},
		{"net..", "net,wifi,arp"},
		{"dns..net", "dns,pub,net"},
		{"..", "reach,dns,pub,net,wifi,arp"},
		{"reach,net..", "reach,net,wifi,arp"},
		{"info", "net"}, // v0.5 alias
		{"net..dns", "!"},
		{"github.com", "-"},
		{"example", "-"},
		{"dns..bogus", "-"},
		{"", "-"},
	}
	for _, c := range cases {
		got, ok, err := parsePhases(c.tok)
		switch {
		case c.want == "-":
			if ok {
				t.Errorf("%q: parsed as phases %v, want not-a-phase-token", c.tok, got)
			}
		case c.want == "!":
			if !ok || err == nil {
				t.Errorf("%q: want phase-shaped error, got ok=%v err=%v", c.tok, ok, err)
			}
		default:
			if !ok || err != nil || strings.Join(got, ",") != c.want {
				t.Errorf("%q: got %v ok=%v err=%v, want %s", c.tok, got, ok, err, c.want)
			}
		}
	}
}

func TestWithDeps(t *testing.T) {
	got := withDeps([]string{"dns"})
	want := map[string]bool{"dns": true, "net": true}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("withDeps(dns) = %v, want %v", got, want)
	}
	if got := withDeps([]string{"pub"}); !reflect.DeepEqual(got, map[string]bool{"pub": true}) {
		t.Errorf("withDeps(pub) = %v", got)
	}
}

func TestExpandV(t *testing.T) {
	got := expandV([]string{"-vv", "dns", "-vvv", "-v", "--verbose", "-vx"})
	want := []string{"-v", "-v", "dns", "-v", "-v", "-v", "-v", "--verbose", "-vx"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("expandV = %v, want %v", got, want)
	}
}
