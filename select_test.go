package main

import (
	"strings"
	"testing"
)

// The selection grammar (docs/specs/cli.md § Probe filters):
//
//	part = [phases] ["(" param,… ")"] *(":" facet) ["+"]
//	facet = word | "(" word,… ")"
//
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
		// filters per part, per phase; ':' narrows (AND across dimensions)
		{"..dns:4", "reach:v4 dns:v4"},
		{"reach:4,dns:cf", "reach:v4 dns:cloudflare"},
		{"dns:cf:v4", "dns:cloudflare:v4"},
		{"reach:captive:firefox", "reach:firefox:captive"},
		{"arp:gw", "arp:gateway"},
		// '( … )' holds alternatives within one dimension
		{"dns:(cf,quad9):v4", "dns:(cloudflare,quad9):v4"},
		{"dns:(CF,Q9):V4", "dns:(cloudflare,quad9):v4"}, // case-insensitive
		{"dns:(sys,ts)", "dns:(system,tailnet)"},
		{"reach:(v4,v6)", "reach:(v4,v6)"},
		{"reach:(4,6):tcp", "reach:(v4,v6):tcp"},
		{"dns:(cf)", "dns:cloudflare"},
		{"dns:(9.9.9.9,2620:fe::fe)", "dns:(9.9.9.9,[2620:fe::fe])"},
		{"dns:([2620:fe::fe],9.9.9.9):v6", "dns:v6:([2620:fe::fe],9.9.9.9)"},
		{":(cf,quad9)", "reach:(cloudflare,quad9) dns:(cloudflare,quad9) pub:(cloudflare,quad9)"},
		// phase parameters: dns record types
		{"dns(HTTPS)", "dns(HTTPS)"},
		{"dns(https,Txt)", "dns(HTTPS,TXT)"},
		{"dns(HTTPS):cf", "dns(HTTPS):cloudflare"},
		{"dns(A,AAAA,HTTPS,SVCB,TXT,MX,NS,CNAME,SOA,CAA)", "dns(A,AAAA,HTTPS,SVCB,TXT,MX,NS,CNAME,SOA,CAA)"},
		{"dns(A,a)", "dns(A)"},
		{"dns(A,AAAA),reach", "reach dns(A,AAAA)"}, // the top-level comma respects parentheses
		{"reach,dns(TXT):(cf,quad9):v4+", "reach dns(TXT):(cloudflare,quad9):v4 +dns"},
		{"dns(MX),dns(TXT):cf", "dns(MX,TXT)"}, // types: the union over dns parts; the unfiltered part wins
		// the same phase in several parts: OR; an unfiltered part wins
		{"reach:4,reach:cf", "reach:v4|cloudflare"},
		{"reach:4,..dns", "reach dns"},
		{"dns,:cf", "reach:cloudflare dns pub:cloudflare"},
		// a leading ':' means every phase the words can apply to
		{":quad9", "reach:quad9 dns:quad9"},
		{":4", "reach:v4 dns:v4 pub:v4 arp:v4"},
		{":v6", "reach:v6 dns:v6 pub:v6 arp:v6"},
		{":gw", "reach:gateway arp:gateway"},
		// phase-scoped words: tcp is a kind in reach and a transport in dns
		{":tcp", "reach:tcp dns:tcp"},
		{"reach:tcp", "reach:tcp"},
		{"dns:tcp", "dns:tcp"},
		{"..dns:tcp", "reach:tcp dns:tcp"},
		{"dns:doh:quad9", "dns:quad9:doh"},
		{"dns:dot:q9:v4", "dns:quad9:v4:dot"},
		{"dns:(udp,doh)", "dns:(doh,udp)"},
		{"dns:(udp,DoH):quad9", "dns:quad9:(doh,udp)"},
		{"dns(A,HTTPS):doh:cf", "dns(A,HTTPS):cloudflare:doh"},
		{"dns:lookup:tcp", "dns:lookup:tcp"},
		{":doh", "dns:doh"},
		{":udp", "dns:udp"},
		{":(dot,doh)", "dns:(doh,dot)"},
		{"reach:4,dns:tcp", "reach:v4 dns:tcp"},
		{":ipify", "pub:ipify"},
		{":", "reach dns pub net wifi arp"},
		{":apple:lookup", "reach:apple:lookup dns:apple:lookup pub:apple:lookup net:apple:lookup wifi:apple:lookup arp:apple:lookup"}, // nothing admits it: every phase, so the verdict says so
		// targets and names
		{"reach:9.9.9.10", "reach:9.9.9.10"},
		{"dns:192.168.1.1", "dns:192.168.1.1"},
		{"dns:2620:fe::fe", "dns:[2620:fe::fe]"},
		{"dns:[2620:fe::fe]:4", "dns:v4:[2620:fe::fe]"},
		{"dns:2620:fe::fe:4", "dns:[2620:fe::fe:4]"}, // greedy: brackets disambiguate
		{"reach:::1", "reach:[::1]"},
		{"dns:github.com", "dns name=github.com"},
		{":github.com", "dns name=github.com"},
		{"dns:cf:github.com", "dns:cloudflare name=github.com"},
		{"dns:(github.com,example.org)", "dns name=github.com,example.org"},
		{"dns:", "dns"},
		{"dns:cf:", "dns:cloudflare"}, // a trailing ':' is ignored
		// escalation
		{"dns+", "dns +dns"},
		{"dns(A)+", "dns(A) +dns"},
		{"arp:gw+", "arp:gateway +arp"},
		{"reach:4,dns+", "reach:v4 dns +dns"},
		{"..dns+", "reach dns +reach"},
		// usage errors: phase-shaped but invalid
		{"dns:bogus", "!"},
		{":bogus", "!"},
		{"dns::cf", "!"},
		{"net..dns:4", "!"},
		{"dns:[2620:fe::fe", "!"},
		// a word outside the phases that know it
		{"reach:doh", "!"},
		{"..dns:doh", "!"},
		{"pub:udp", "!"},
		{"reach:(tcp,udp)", "!"},
		// one dimension once per part
		{"dns:tcp:udp", "!"},
		{"dns:(tcp,icmp)", "!"},
		{":tcp:icmp", "!"},
		{"dns:cf:quad9", "!"},
		{"dns:CF:Q9:V4", "!"},
		{"dns:sys:ts", "!"},
		{"reach:4:6", "!"},
		{"reach:v4:4", "!"},
		{"dns:9.9.9.9:1.1.1.1", "!"},
		{"dns:github.com:example.org", "!"},
		{"dns:(cf,quad9):google", "!"},
		// groups: one dimension, no empty words, closed
		{"dns:(cf,v4)", "!"},
		{":(cf,v4)", "!"},
		{"dns:(cf,9.9.9.9)", "!"},
		{"dns:()", "!"},
		{"dns:(cf,)", "!"},
		{"dns:(cf", "!"},
		{"dns:(bogus,cf)", "!"},
		// parameters: only directly after one phase that takes them
		{"..dns(A)", "!"},
		{"dns..(A)", "!"},
		{"reach..dns(A)", "!"},
		{"(A)", "!"},
		{"(A):cf", "!"},
		{"reach(A)", "!"},
		{"dns(BOGUS)", "!"},
		{"dns()", "!"},
		{"dns(A,)", "!"},
		{"dns(A", "!"},
		{"dns(A)x", "!"},
		{"dns(A)(MX)", "!"},
		{"dns:cf(A)", "!"},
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

// Usage errors name the words at fault and suggest the form that works.
func TestParseSelectionErrorText(t *testing.T) {
	cases := []struct{ tok, want string }{
		{"dns:cf:quad9", "cf and quad9 are both providers; write dns:(cf,quad9)"},
		{"dns:cf:v4:quad9", "cf and quad9 are both providers; write dns:(cf,quad9):v4"},
		{"dns(HTTPS):cf:quad9+", "cf and quad9 are both providers; write dns(HTTPS):(cf,quad9)+"},
		{"reach:(cf,q9):google", "(cf,q9) and google are both providers; write reach:(cf,q9,google)"},
		{"reach:4:6", "4 and 6 are both families; write reach:(4,6)"},
		{"dns:sys:ts", "sys and ts are both classes; write dns:(sys,ts)"},
		{"reach:tcp:icmp", "tcp and icmp are both kinds; write reach:(tcp,icmp)"},
		{"dns:tcp:doh", "tcp and doh are both transports; write dns:(tcp,doh)"},
		{"dns:cf:udp:doh+", "udp and doh are both transports; write dns:cf:(udp,doh)+"},
		{"dns:(tcp,icmp)", "(tcp,icmp) mixes a transport and a kind"},
		{"reach:doh", `reach has no "doh": it is a transport in dns`},
		{"..dns:dot", `reach has no "dot": it is a transport in dns`},
		{"dns:9.9.9.9:1.1.1.1", "9.9.9.9 and 1.1.1.1 are both targets; write dns:(9.9.9.9,1.1.1.1)"},
		{":(cf,v4)", "(cf,v4) mixes a provider and a family"},
		{"dns:(cf,9.9.9.9)", "(cf,9.9.9.9) mixes a provider and a target"},
		{"..dns(A)", "parameters go directly after a single phase, not ..dns"},
		{"(A):cf", "parameters go directly after a single phase"},
		{"reach(A)", "reach takes no parameters"},
		{"dns(BOGUS)", `unknown record type "BOGUS" (known — A AAAA HTTPS SVCB TXT MX NS CNAME SOA CAA)`},
		{"dns(A", "unclosed '('"},
		{"dns:(cf", "unclosed '('"},
		{"dns(A)x", `unexpected "x" after dns(A)`},
	}
	for _, c := range cases {
		_, ok, err := parseSelection(c.tok)
		if !ok || err == nil {
			t.Errorf("%q: want a usage error, got ok=%v err=%v", c.tok, ok, err)
			continue
		}
		if !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q:\n got %q\nwant it to contain %q", c.tok, err, c.want)
		}
	}
}

// Transports are listed with the phase that takes them.
func TestKnownWordsTransport(t *testing.T) {
	if k := knownWords(); !strings.Contains(k, "transport (dns): doh dot tcp udp") {
		t.Errorf("known words: %s", k)
	}
}

// Each phase in a part gets the filter its own words mean: tcp is a kind in
// reach and a transport in dns.
func TestParseSelectionPhaseScoped(t *testing.T) {
	sel, _, err := parseSelection(":tcp")
	if err != nil {
		t.Fatal(err)
	}
	r, d := sel.Filters["reach"], sel.Filters["dns"]
	if len(r) != 1 || !r[0].Kind["tcp"] || len(r[0].Transport) != 0 {
		t.Errorf("reach: %+v", r)
	}
	if len(d) != 1 || !d[0].Transport["tcp"] || len(d[0].Kind) != 0 {
		t.Errorf("dns: %+v", d)
	}
}

// The family words are v4 and v6; 4 and 6 are aliases, listed as such.
func TestKnownWordsFamily(t *testing.T) {
	if k := knownWords(); !strings.Contains(k, "family: v4 v6 (aliases 4 6)") {
		t.Errorf("known words: %s", k)
	}
}

func TestParseSelectionTypes(t *testing.T) {
	for _, c := range []struct{ tok, want string }{
		{"dns", ""},
		{"reach,dns", ""},
		{"dns(https,A)", "HTTPS A"},
		{"dns(TXT):cf,dns(MX,txt)", "TXT MX"},
	} {
		sel, _, err := parseSelection(c.tok)
		if err != nil {
			t.Fatalf("%q: %v", c.tok, err)
		}
		if got := strings.Join(sel.Types, " "); got != c.want {
			t.Errorf("%q: types %q, want %q", c.tok, got, c.want)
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
