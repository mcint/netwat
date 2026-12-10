package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestEscalation(t *testing.T) {
	fail := func(sec string) Result { return Result{Section: sec, Kind: "x", Status: Fail} }
	ok := func(sec string) Result { return Result{Section: sec, Kind: "x", Status: OK} }
	cases := []struct {
		tok    string
		always bool
		rs     []Result
		failed string
		more   string
	}{
		{"dns+", false, []Result{fail("dns")}, "dns", "reach"},
		{"dns+", false, []Result{ok("dns")}, "", ""},
		{"dns", false, []Result{fail("dns")}, "", ""},        // no '+', setting off
		{"dns", true, []Result{fail("dns")}, "dns", "reach"}, // the setting applies '+' to every part
		{"arp:gw+", false, []Result{fail("arp")}, "arp", "reach,dns,pub,net,wifi"},
		{"reach,arp+", false, []Result{fail("arp")}, "arp", "dns,pub,net,wifi"}, // already-run phases excluded
		{"reach,arp+", false, []Result{fail("reach")}, "", ""},                  // only the part's own rows count
		{"reach+", false, []Result{fail("reach")}, "", ""},                      // nothing before reach
		{"pub+,arp+", false, []Result{fail("pub"), fail("arp")}, "pub,arp", "reach,dns,net,wifi"},
		{"dns..pub+", false, []Result{fail("pub")}, "pub", "reach"}, // before the part's first phase
		{"dns+", false, []Result{{Section: "dns", Status: Skip}, {Section: "dns", Status: Warn}}, "", ""},
	}
	for _, c := range cases {
		sel, _, err := parseSelection(c.tok)
		if err != nil {
			t.Fatal(err)
		}
		failed, more := escalation(sel, c.always, c.rs)
		if strings.Join(failed, ",") != c.failed || strings.Join(more, ",") != c.more {
			t.Errorf("%q always=%v: failed %v → %v, want %q → %q", c.tok, c.always, failed, more, c.failed, c.more)
		}
	}
}

// The second pass runs every earlier phase unfiltered; the combined view
// covers both passes (history records the union).
func TestPassOpts(t *testing.T) {
	sel, _, _ := parseSelection("arp:gw+")
	o := &Opts{Sel: sel, Phases: sel.Phases, Names: []string{"example.com"}}
	p2 := o.pass([]string{"reach", "net"})
	if p2.Sel == nil || len(p2.Sel.Filters) != 0 || strings.Join(p2.Phases, ",") != "reach,net" ||
		!p2.Sections["reach"] || p2.Sections["arp"] || !p2.Run["net"] {
		t.Errorf("second pass: %+v sel %v", p2, p2.Sel)
	}
	all := o.union([]string{"reach", "net"})
	if strings.Join(all.Phases, ",") != "reach,net,arp" || !all.Sections["arp"] || !all.Sections["reach"] {
		t.Errorf("union: %v %v", all.Phases, all.Sections)
	}
}

func TestEscalatedHeader(t *testing.T) {
	var b bytes.Buffer
	p := &printer{o: &Opts{}, w: &b}
	p.escalated([]string{"dns"}, []string{"reach"})
	if got := b.String(); got != "── escalated: dns failed → reach\n" {
		t.Errorf("header %q", got)
	}
	b.Reset()
	p.o.JSON = true
	p.escalated([]string{"dns"}, []string{"reach"})
	if got := b.String(); !strings.Contains(got, `"type":"escalate"`) || !strings.Contains(got, `"phases":["reach"]`) {
		t.Errorf("json %q", got)
	}
}

func TestEscalateSettingDefaultOff(t *testing.T) {
	s, err := loadSettings(t.TempDir()+"/none.json", func(k string) string {
		if k == "NETCHECK_ESCALATE" {
			return "1"
		}
		return ""
	})
	if err != nil {
		t.Fatal(err)
	}
	if v, src := s.Bool("escalate"); !v || src != "env" {
		t.Errorf("escalate = %v from %s, want on from env", v, src)
	}
	if builtinSettings["escalate"] != "off" {
		t.Errorf("built-in escalate = %q", builtinSettings["escalate"])
	}
}
