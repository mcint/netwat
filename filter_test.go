package main

import (
	"sort"
	"strings"
	"testing"
)

// filterOpts builds Opts for a selection token against a fixed quick profile
// (captive: apple), with no network involved.
func filterOpts(t *testing.T, tok string) *Opts {
	t.Helper()
	sel := allPhases()
	if tok != "" {
		var ok bool
		var err error
		if sel, ok, err = parseSelection(tok); !ok || err != nil {
			t.Fatalf("%q: ok=%v err=%v", tok, ok, err)
		}
	}
	o := &Opts{Sel: sel, Profile: "quick", Names: append([]string{"example.com"}, sel.Names...),
		Prof: &Profile{Name: "quick", Reach: []target{quad9v4, quad9v6}, DNS: []target{quad9v4, quad9v6}, Captive: []string{"apple"}}}
	o.Run, o.Types = withDeps(sel.Phases), sel.Types
	return o
}

func specList(ps []probeSpec) string {
	var out []string
	for _, p := range ps {
		s := p.kind + " " + p.class
		if p.provider != "" {
			s += " " + p.provider
		}
		if p.target != "" {
			s += " " + p.target
		}
		if p.transport != "" && p.transport != "udp" {
			s += "/" + p.transport
		}
		if p.qname != "" && p.qname != "example.com" && p.kind == "lookup" {
			s += " " + p.qname
		}
		if p.qtype != "" {
			s += " " + p.qtype
		}
		out = append(out, s)
	}
	sort.Strings(out)
	return strings.Join(out, "; ")
}

func TestReachPlan(t *testing.T) {
	cases := []struct{ tok, want string }{
		{"reach", "captive  apple; icmp internet quad9 2620:fe::fe; icmp internet quad9 9.9.9.9; tcp internet quad9 2620:fe::fe; tcp internet quad9 9.9.9.9"},
		{"reach:4", "icmp internet quad9 9.9.9.9; tcp internet quad9 9.9.9.9"},
		{"reach:tcp:6", "tcp internet quad9 2620:fe::fe"},
		// a provider word pulls in its known targets, absent from quick
		{"reach:cf", "icmp internet cloudflare 1.1.1.1; icmp internet cloudflare 2606:4700:4700::1111; tcp internet cloudflare 1.1.1.1; tcp internet cloudflare 2606:4700:4700::1111"},
		// ...but only for a family where the profile has none of that provider: one target stays one
		{"reach:quad9:tcp", "tcp internet quad9 2620:fe::fe; tcp internet quad9 9.9.9.9"},
		// an IP overrides the targets
		{"reach:9.9.9.10", "icmp internet quad9 9.9.9.10; tcp internet quad9 9.9.9.10"},
		{"reach:192.0.2.7:icmp", "icmp internet 192.0.2.7"},
		{"reach:captive:firefox", "captive  firefox"},
		{"reach:captive", "captive  apple"},
		{"reach:gw", ""},
		{"reach:4,reach:apple", "captive  apple; icmp internet quad9 9.9.9.9; tcp internet quad9 9.9.9.9"},
	}
	for _, c := range cases {
		if got := specList(reachPlan(filterOpts(t, c.tok))); got != c.want {
			t.Errorf("%s:\n got %s\nwant %s", c.tok, got, c.want)
		}
	}
}

func TestCandidatesPull(t *testing.T) {
	ips := func(ts []target) string {
		var out []string
		for _, t := range ts {
			out = append(out, t.ip)
		}
		return strings.Join(out, " ")
	}
	q9 := dimSet{"quad9": true}
	if got := ips(candidates([]target{quad9v4}, q9, nil, false, false)); got != "9.9.9.9 2620:fe::fe" {
		t.Errorf("quad9 over a v4-only base: %s", got)
	}
	if got := ips(candidates(nil, q9, nil, false, false)); got != "9.9.9.9 149.112.112.112 2620:fe::fe" {
		t.Errorf("quad9 over an empty base: %s", got)
	}
	if got := ips(candidates(nil, q9, []string{"2620:fe::9"}, false, true)); got != "9.9.9.9 149.112.112.112 2620:fe::9" {
		t.Errorf("-4 drops pulled v6, keeps an explicit address: %s", got)
	}
}

func TestDNSBasePlan(t *testing.T) {
	cases := []struct{ tok, want string }{
		{"dns", "canary system; lookup public quad9 2620:fe::fe; lookup public quad9 9.9.9.9; lookup system"},
		{"dns:sys", "canary system; lookup system"},
		{"dns:canary", "canary system"},
		{"dns:cf", "lookup public cloudflare 1.1.1.1; lookup public cloudflare 2606:4700:4700::1111"},
		{"dns:quad9:6", "lookup public quad9 2620:fe::fe"},
		{"dns:github.com", "canary system; lookup public quad9 2620:fe::fe; lookup public quad9 9.9.9.9; lookup system; lookup system github.com"},
		{"dns:192.0.2.1", ""}, // overrides are classified once net is known (dependentPlan)
		// record types: one lookup per server per type; the canary stays one address query
		{"dns(HTTPS)", "canary system; lookup public quad9 2620:fe::fe HTTPS; lookup public quad9 9.9.9.9 HTTPS; lookup system HTTPS"},
		{"dns(A,AAAA)", "canary system; lookup public quad9 2620:fe::fe A; lookup public quad9 2620:fe::fe AAAA; lookup public quad9 9.9.9.9 A; lookup public quad9 9.9.9.9 AAAA; lookup system A; lookup system AAAA"},
		{"dns(TXT,MX):cf:v4", "lookup public cloudflare 1.1.1.1 MX; lookup public cloudflare 1.1.1.1 TXT"},
		{"dns(HTTPS):sys", "canary system; lookup system HTTPS"},
		{"dns(CAA):sys:github.com", "canary system; lookup system CAA; lookup system github.com CAA"},
		// transports: udp by default; a transport word adds that transport and keeps only it
		{"dns:udp", "lookup public quad9 2620:fe::fe; lookup public quad9 9.9.9.9"},
		{"dns:tcp", "lookup public quad9 2620:fe::fe/tcp; lookup public quad9 9.9.9.9/tcp"},
		{":tcp", "lookup public quad9 2620:fe::fe/tcp; lookup public quad9 9.9.9.9/tcp"},
		{"dns:doh", "lookup public quad9 2620:fe::fe/doh; lookup public quad9 9.9.9.9/doh"},
		{"dns:dot:quad9:v4", "lookup public quad9 9.9.9.9/dot"},
		{"dns:(udp,doh):quad9", "lookup public quad9 2620:fe::fe; lookup public quad9 2620:fe::fe/doh; lookup public quad9 9.9.9.9; lookup public quad9 9.9.9.9/doh"},
		{"dns(A,HTTPS):doh:cf:v4", "lookup public cloudflare 1.1.1.1/doh A; lookup public cloudflare 1.1.1.1/doh HTTPS"},
		{"dns:dot:google", "lookup public google 2001:4860:4860::8888/dot; lookup public google 8.8.8.8/dot"},
		{"dns:sys:doh", ""}, // the system path has no transport of its own
		{"dns:canary:doh", ""},
	}
	for _, c := range cases {
		if got := specList(dnsBasePlan(filterOpts(t, c.tok))); got != c.want {
			t.Errorf("%s:\n got %s\nwant %s", c.tok, got, c.want)
		}
	}
	// -tcp adds the tcp transport to every direct query
	o := filterOpts(t, "dns:4")
	o.TCP, o.Servers = true, []string{"192.0.2.53"}
	if got, want := specList(dnsBasePlan(o)), "lookup custom 192.0.2.53; lookup custom 192.0.2.53/tcp; lookup public quad9 9.9.9.9; lookup public quad9 9.9.9.9/tcp"; got != want {
		t.Errorf("dns:4 -tcp -server:\n got %s\nwant %s", got, want)
	}
	o = filterOpts(t, "dns(SOA):v4")
	o.TCP, o.Servers = true, []string{"192.0.2.53"}
	if got, want := specList(dnsBasePlan(o)), "lookup custom 192.0.2.53 SOA; lookup custom 192.0.2.53/tcp SOA; lookup public quad9 9.9.9.9 SOA; lookup public quad9 9.9.9.9/tcp SOA"; got != want {
		t.Errorf("dns(SOA):v4 -tcp -server:\n got %s\nwant %s", got, want)
	}
	// a custom server has no DoT/DoH endpoint
	o = filterOpts(t, "dns:doh:v4")
	o.Servers = []string{"192.0.2.53"}
	if got, want := specList(dnsBasePlan(o)), "lookup public quad9 9.9.9.9/doh"; got != want {
		t.Errorf("dns:doh:v4 -server:\n got %s\nwant %s", got, want)
	}
	// profile all adds dot and doh for its public providers, and nothing else
	o = filterOpts(t, "dns:quad9:v4")
	o.Prof = &Profile{Name: "all", DNS: allPublic, Transports: []string{"dot", "doh"}}
	if got, want := specList(dnsBasePlan(o)), "lookup public quad9 149.112.112.112; lookup public quad9 149.112.112.112/doh; lookup public quad9 149.112.112.112/dot; lookup public quad9 9.9.9.9; lookup public quad9 9.9.9.9/doh; lookup public quad9 9.9.9.9/dot"; got != want {
		t.Errorf("all dns:quad9:v4:\n got %s\nwant %s", got, want)
	}
	o = filterOpts(t, "dns:sys")
	o.Prof = &Profile{Name: "all", DNS: allPublic, Transports: []string{"dot", "doh"}}
	if got, want := specList(dnsBasePlan(o)), "canary system; lookup system"; got != want {
		t.Errorf("all dns:sys:\n got %s\nwant %s", got, want)
	}
}

func TestDependentPlan(t *testing.T) {
	ni := &NetInfo{GW4: "192.168.1.1", GW6: "fe80::1", GW6If: "en0", Tailnet: true,
		DHCP: &DHCP{DNS: []string{"192.168.1.1"}}, ResolvConf: []string{"192.168.1.1", "127.0.0.1", "9.9.9.9"}}
	cases := []struct{ tok, want string }{
		{"reach", "icmp gateway 192.168.1.1; icmp gateway fe80::1"},
		{"reach:gw:4", "icmp gateway 192.168.1.1"},
		{"reach:cf", ""},
		{"dns", "canary lan 192.168.1.1; lookup lan 192.168.1.1; lookup stub 127.0.0.1; lookup tailnet 100.100.100.100"},
		{"dns:lan", "canary lan 192.168.1.1; lookup lan 192.168.1.1"},
		{"dns:(ts,stub)", "lookup stub 127.0.0.1; lookup tailnet 100.100.100.100"},
		{"dns:lookup:4", "lookup lan 192.168.1.1; lookup stub 127.0.0.1; lookup tailnet 100.100.100.100"},
		// an override that is a known resolver keeps its class; others are custom or public
		{"dns:192.168.1.1", "canary lan 192.168.1.1; lookup lan 192.168.1.1"},
		{"dns:192.0.2.1", "lookup custom 192.0.2.1"},
		{"dns:9.9.9.10", "lookup public quad9 9.9.9.10"},
		{"dns:9.9.9.9", ""}, // in the profile: dnsBasePlan queries it as public
		{"dns(TXT)", "canary lan 192.168.1.1; lookup lan 192.168.1.1 TXT; lookup stub 127.0.0.1 TXT; lookup tailnet 100.100.100.100 TXT"},
		{"dns(NS,SOA):192.0.2.1", "lookup custom 192.0.2.1 NS; lookup custom 192.0.2.1 SOA"},
		{"reach,dns(TXT):lan", "canary lan 192.168.1.1; icmp gateway 192.168.1.1; icmp gateway fe80::1; lookup lan 192.168.1.1 TXT"},
		// transports: LAN, tailnet and stub resolvers speak udp and tcp, never dot/doh
		{"dns:udp", "canary lan 192.168.1.1; lookup lan 192.168.1.1; lookup stub 127.0.0.1; lookup tailnet 100.100.100.100"},
		{"dns:tcp:lan", "lookup lan 192.168.1.1/tcp"},
		{"dns:doh", ""},
		{"dns:(dot,doh):lan", ""},
		{"dns:1.1.1.1:dot", "lookup public cloudflare 1.1.1.1/dot"},
		{"dns:9.9.9.10:doh", ""}, // no DoH endpoint known for it
		{"dns:192.0.2.1:(udp,dot)", "lookup custom 192.0.2.1"},
	}
	for _, c := range cases {
		if got := specList(dependentPlan(filterOpts(t, c.tok), ni)); got != c.want {
			t.Errorf("%s:\n got %s\nwant %s", c.tok, got, c.want)
		}
	}
	// the v6 gateway keeps its zone for the ping, not for matching
	for _, s := range dependentPlan(filterOpts(t, "reach:6"), ni) {
		if s.t.ip != "fe80::1%en0" || s.target != "fe80::1" {
			t.Errorf("gw6 spec: ping %q, target %q", s.t.ip, s.target)
		}
	}
}

func TestPubPlan(t *testing.T) {
	names := func(ms []pubMethod) string {
		var out []string
		for _, m := range ms {
			out = append(out, pubProvider(m)+m.fam)
		}
		sort.Strings(out)
		return strings.Join(out, " ")
	}
	cases := []struct{ tok, want string }{
		{"pub", "cloudflare4 cloudflare6"},
		{"pub:4", "cloudflare4"},
		{"pub:opendns", "opendns4 opendns6"},
		{"pub:ipify:6", "ipify6"},
		{"pub:quad9", ""},
	}
	for _, c := range cases {
		if got := names(pubPlan(filterOpts(t, c.tok))); got != c.want {
			t.Errorf("%s: got %q, want %q", c.tok, got, c.want)
		}
	}
}

// The defensive row filter agrees with the spawn-time attributes, and leaves
// the arp neighbour table alone.
func TestWantRow(t *testing.T) {
	rows := map[string]Result{
		"tcp-q9":   {Section: "reach", Kind: "tcp", Class: "internet", Fam: "4", Provider: "quad9", Target: "9.9.9.9:443"},
		"icmp-gw6": {Section: "reach", Kind: "icmp", Class: "gateway", Fam: "6", Target: "fe80::1%en0"},
		"captive":  {Section: "reach", Kind: "captive", Class: "apple", Provider: "apple", Target: "http://captive.apple.com/"},
		"dns-sys":  {Section: "dns", Kind: "lookup", Class: "system", Target: "os resolver"},
		"dns-q9":   {Section: "dns", Kind: "lookup", Class: "public", Provider: "quad9", Target: "2620:fe::fe"},
		"dns-tcp":  {Section: "dns", Kind: "lookup", Class: "public", Provider: "quad9", Target: "9.9.9.9/tcp"},
		"pub-cf":   {Section: "pub", Kind: "dns", Class: "cloudflare", Fam: "4", Provider: "cloudflare", Target: "1.1.1.1"},
		"arp-gw":   {Section: "arp", Kind: "gateway", Fam: "4", Target: "192.168.1.1"},
		"arp-n":    {Section: "arp", Kind: "neigh", Fam: "4", Target: "192.168.1.9"},
	}
	cases := []struct{ tok, want string }{
		{"", "arp-gw arp-n captive dns-q9 dns-sys dns-tcp icmp-gw6 pub-cf tcp-q9"},
		{":4", "arp-gw arp-n dns-tcp pub-cf tcp-q9"},
		{":6", "arp-n dns-q9 icmp-gw6"},
		{":quad9", "arp-gw arp-n dns-q9 dns-tcp pub-cf tcp-q9"}, // pub, arp unselected by ':quad9': unfiltered
		{"reach:gw,arp:gw", "arp-gw arp-n dns-q9 dns-sys dns-tcp icmp-gw6 pub-cf"},
		{"reach:apple", "arp-gw arp-n captive dns-q9 dns-sys dns-tcp pub-cf"},
		{"dns:sys", "arp-gw arp-n captive dns-sys icmp-gw6 pub-cf tcp-q9"},
		{"pub:cf:4", "arp-gw arp-n captive dns-q9 dns-sys dns-tcp icmp-gw6 pub-cf tcp-q9"},
		{"reach:fe80::1", "arp-gw arp-n dns-q9 dns-sys dns-tcp icmp-gw6 pub-cf"},
	}
	for _, c := range cases {
		o := filterOpts(t, c.tok)
		var got []string
		for k, x := range rows {
			if o.wantRow(x) {
				got = append(got, k)
			}
		}
		sort.Strings(got)
		if g := strings.Join(got, " "); g != c.want {
			t.Errorf("%q:\n got %s\nwant %s", c.tok, g, c.want)
		}
	}
}
