package main

import (
	"reflect"
	"strings"
	"testing"
)

// The transport sits before the address so a clipped name column never hides it.
func TestLookupName(t *testing.T) {
	for _, c := range []struct{ label, server, transport, qtype, want string }{
		{"quad9", "9.9.9.9", "udp", "", "quad9 9.9.9.9"},
		{"quad9", "9.9.9.9", "", "", "quad9 9.9.9.9"},
		{"quad9", "9.9.9.9", "tcp", "", "quad9 tcp 9.9.9.9"},
		{"quad9", "149.112.112.112", "doh", "", "quad9 doh 149.112.112.112"},
		{"cloudflare", "2606:4700:4700::1111", "dot", "HTTPS", "cloudflare dot 2606:4700:4700::1111 HTTPS"},
		{"system", "", "", "AAAA", "system AAAA"},
	} {
		if got := lookupName(c.label, c.server, c.transport, c.qtype); got != c.want {
			t.Errorf("lookupName(%q,%q,%q,%q) = %q, want %q", c.label, c.server, c.transport, c.qtype, got, c.want)
		}
	}
}

// Public DNS failing only over the TLS transports is a finding, not "all good".
func TestVerdictTransportSplit(t *testing.T) {
	o := &Opts{Sections: map[string]bool{"dns": true}, Phases: []string{"dns"}}
	rs := []Result{
		{Section: "dns", Kind: "lookup", Class: "system", Status: OK},
		{Section: "dns", Kind: "lookup", Class: "public", Transport: "udp", Status: OK},
		{Section: "dns", Kind: "lookup", Class: "public", Transport: "doh", Status: Fail},
		{Section: "dns", Kind: "lookup", Class: "public", Transport: "dot", Status: Fail},
	}
	v := verdict(rs, o)
	notes := strings.Join(v.notes, " ")
	if v.exit != 1 || !strings.Contains(notes, "dot, doh") || !strings.Contains(notes, "udp") {
		t.Errorf("exit %d notes %v", v.exit, v.notes)
	}
}

func TestVerdictPublicDownSystemUp(t *testing.T) {
	o := &Opts{Sections: map[string]bool{"dns": true}, Phases: []string{"dns"}}
	rs := []Result{
		{Section: "dns", Kind: "lookup", Class: "system", Status: OK},
		{Section: "dns", Kind: "lookup", Class: "public", Transport: "udp", Status: Fail},
	}
	v := verdict(rs, o)
	if v.exit < 1 || !strings.Contains(strings.Join(v.notes, " "), "public resolvers") {
		t.Errorf("exit %d notes %v", v.exit, v.notes)
	}
}

// The command word may follow flags: `netcheck --no-log check dns`.
func TestSplitCommand(t *testing.T) {
	for _, c := range []struct {
		in       []string
		cmd      string
		restWant []string
	}{
		{[]string{"check", "dns"}, "check", []string{"dns"}},
		{[]string{"--no-log", "check", "dns"}, "check", []string{"--no-log", "dns"}},
		{[]string{"-t", "1s", "history"}, "history", []string{"-t", "1s"}},
		{[]string{"-t=1s", "dns:cf"}, "dns:cf", []string{"-t=1s"}},
		{[]string{"--profile", "all", "-v"}, "netcheck", []string{"--profile", "all", "-v"}},
		{[]string{"-v"}, "netcheck", []string{"-v"}},
		{nil, "netcheck", nil},
		{[]string{"--", "check"}, "netcheck", []string{"--", "check"}},
	} {
		cmd, rest := splitCommand(c.in)
		if cmd != c.cmd || !reflect.DeepEqual(rest, c.restWant) {
			t.Errorf("splitCommand(%q) = %q %q, want %q %q", c.in, cmd, rest, c.cmd, c.restWant)
		}
	}
}
