package main

import (
	"strings"
	"testing"
)

// The selection grammar: PART[,PART…], PART = [PHASESEL][:WORD…][+].
// want is the Selection's String(), "!" for a usage error, "-" for not a
// selection token (a name).
func TestParseSelection(t *testing.T) {
	cases := []struct{ tok, want string }{
		// plain phase tokens keep working
		{"dns", "dns"},
		{"reach,dns", "reach dns"},
		{"..pub", "reach dns pub"},
		{"net..", "net wifi arp"},
		{"info", "net"},
		// filters per part, per phase
		{"..dns:4", "reach:4 dns:4"},
		{"reach:4,dns:cf", "reach:4 dns:cloudflare"},
		{"dns:cf:quad9:4", "dns:cloudflare:quad9:4"},
		{"dns:CF:Q9:V4", "dns:cloudflare:quad9:4"}, // case-insensitive
		{"dns:sys:ts", "dns:system:tailnet"},
		{"reach:captive:firefox", "reach:firefox:captive"},
		{"arp:gw", "arp:gateway"},
		// the same phase in several parts: OR; an unfiltered part wins
		{"reach:4,reach:cf", "reach:4|cloudflare"},
		{"reach:4,..dns", "reach dns"},
		{"dns,:cf", "reach:cloudflare dns pub:cloudflare"},
		// a leading ':' means every phase the words can apply to
		{":quad9", "reach:quad9 dns:quad9"},
		{":4", "reach:4 dns:4 pub:4 arp:4"},
		{":gw", "reach:gateway arp:gateway"},
		{":tcp", "reach:tcp"},
		{":ipify", "pub:ipify"},
		{":", "reach dns pub net wifi arp"},
		{":apple:lookup", "reach:apple:lookup dns:apple:lookup pub:apple:lookup net:apple:lookup wifi:apple:lookup arp:apple:lookup"}, // nothing admits it: every phase, so the verdict says so
		// targets and names
		{"reach:9.9.9.10", "reach:9.9.9.10"},
		{"dns:192.168.1.1", "dns:192.168.1.1"},
		{"dns:2620:fe::fe", "dns:[2620:fe::fe]"},
		{"dns:[2620:fe::fe]:4", "dns:4:[2620:fe::fe]"},
		{"dns:2620:fe::fe:4", "dns:[2620:fe::fe:4]"}, // greedy: brackets disambiguate
		{"reach:::1", "reach:[::1]"},
		{"dns:github.com", "dns name=github.com"},
		{":github.com", "dns name=github.com"},
		{"dns:cf:github.com", "dns:cloudflare name=github.com"},
		{"dns:", "dns"},
		// escalation
		{"dns+", "dns +dns"},
		{"arp:gw+", "arp:gateway +arp"},
		{"reach:4,dns+", "reach:4 dns +dns"},
		{"..dns+", "reach dns +reach"},
		// usage errors: phase-shaped but invalid
		{"dns:bogus", "!"},
		{":bogus", "!"},
		{"dns::cf", "!"},
		{"net..dns:4", "!"},
		{"dns:[2620:fe::fe", "!"},
		// not selection tokens: names
		{"github.com", "-"},
		{"example", "-"},
		{"foo:quad9", "-"},
		{"9.9.9.9", "-"},
		{"::1", "-"},
		{"2620:fe::fe", "-"},
		{"+", "-"},
		{"dns,,reach", "-"},
		{"", "-"},
	}
	for _, c := range cases {
		sel, ok, err := parseSelection(c.tok)
		switch c.want {
		case "-":
			if ok {
				t.Errorf("%q: parsed as a selection (%v, err %v), want a name", c.tok, sel, err)
			}
		case "!":
			if !ok || err == nil {
				t.Errorf("%q: want a usage error, got ok=%v err=%v", c.tok, ok, err)
			}
		default:
			if !ok || err != nil {
				t.Errorf("%q: ok=%v err=%v, want %s", c.tok, ok, err, c.want)
				continue
			}
			if got := sel.String(); got != c.want {
				t.Errorf("%q: got %q, want %q", c.tok, got, c.want)
			}
		}
	}
}

func TestParseSelectionUnknownWordListsKnown(t *testing.T) {
	_, ok, err := parseSelection("dns:bogus")
	if !ok || err == nil {
		t.Fatalf("ok=%v err=%v", ok, err)
	}
	for _, w := range []string{`"bogus"`, "quad9", "cf", "firefox", "v6", "tailnet", "canary", "IP", "hostname"} {
		if !strings.Contains(err.Error(), w) {
			t.Errorf("error %q should mention %s", err, w)
		}
	}
}

func TestParseSelectionParts(t *testing.T) {
	sel, _, err := parseSelection("reach:4,dns:cf+")
	if err != nil {
		t.Fatal(err)
	}
	if len(sel.Parts) != 2 || sel.Parts[0].Escalate || !sel.Parts[1].Escalate {
		t.Fatalf("parts %+v", sel.Parts)
	}
	if strings.Join(sel.Parts[1].Phases, ",") != "dns" || strings.Join(sel.Phases, ",") != "reach,dns" {
		t.Errorf("phases: part %v, all %v", sel.Parts[1].Phases, sel.Phases)
	}
}

// The matcher: AND across dimensions, OR within one; a probe without a value
// in a filtered dimension does not match.
func TestFilterMatch(t *testing.T) {
	q4 := probeAttrs{provider: "quad9", fam: "4", class: "public", kind: "lookup", target: "9.9.9.9"}
	cf6 := probeAttrs{provider: "cloudflare", fam: "6", class: "public", kind: "lookup", target: "2606:4700:4700::1111"}
	sys := probeAttrs{class: "system", kind: "lookup"}
	cap := probeAttrs{provider: "apple", kind: "captive"}
	gw := probeAttrs{fam: "4", class: "gateway", kind: "icmp", target: "192.168.1.1"}
	cases := []struct {
		words string
		a     probeAttrs
		want  bool
	}{
		{"", q4, true},
		{"quad9", q4, true},
		{"quad9", cf6, false},
		{"cf:quad9", cf6, true},    // OR within provider
		{"cf:quad9:4", cf6, false}, // AND with family
		{"cf:quad9:4", q4, true},
		{"6", cf6, true},
		{"4:6", cf6, true},
		{"sys", sys, true},
		{"4", sys, false},     // no family: a family filter excludes it
		{"quad9", sys, false}, // no provider
		{"captive", cap, true},
		{"captive:firefox", cap, false},
		{"apple", cap, true},
		{"gw", gw, true},
		{"gw:6", gw, false},
		{"internet", gw, false},
		{"192.168.1.1", gw, true},
		{"192.168.1.2", gw, false},
		{"9.9.9.9:lookup", q4, true},
		{"9.9.9.9:canary", q4, false},
		{"2606:4700:4700::1111", cf6, true},
	}
	for _, c := range cases {
		f := Filter{}
		if c.words != "" {
			ws, err := splitWords(c.words)
			if err != nil {
				t.Fatal(err)
			}
			for _, w := range ws {
				if _, err := f.add(w); err != nil {
					t.Fatalf("%q: %v", c.words, err)
				}
			}
		}
		if got := f.match(c.a); got != c.want {
			t.Errorf("filter %q on %+v: got %v, want %v", c.words, c.a, got, c.want)
		}
	}
}

// Opts.want ORs the filters of every part that selects the phase; phases
// without filters, and a nil selection, want everything.
func TestOptsWant(t *testing.T) {
	sel, _, err := parseSelection("reach:4,reach:cf,dns")
	if err != nil {
		t.Fatal(err)
	}
	o := &Opts{Sel: sel}
	for _, c := range []struct {
		phase string
		a     probeAttrs
		want  bool
	}{
		{"reach", probeAttrs{provider: "quad9", fam: "4", kind: "tcp"}, true},
		{"reach", probeAttrs{provider: "cloudflare", fam: "6", kind: "tcp"}, true},
		{"reach", probeAttrs{provider: "quad9", fam: "6", kind: "tcp"}, false},
		{"dns", probeAttrs{class: "system"}, true},
		{"pub", probeAttrs{provider: "opendns"}, true},
	} {
		if got := o.want(c.phase, c.a); got != c.want {
			t.Errorf("%s %+v: got %v, want %v", c.phase, c.a, got, c.want)
		}
	}
	if !(&Opts{}).want("reach", probeAttrs{}) {
		t.Error("nil selection must want everything")
	}
}
