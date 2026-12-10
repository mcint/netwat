package main

// The selection token (docs/specs/cli.md § Selection, Probe filters and
// Escalation):
//
//	TOKEN = PART[,PART…]
//	PART  = [PHASESEL][:WORD…][+]
//
// PHASESEL is a phase or a range (phase.go); empty with a ':' means every
// phase the words can apply to. A WORD is a provider, family, class or kind
// (filterWords), an IP (a target that overrides the profile's), or a hostname
// (a name to resolve). Words AND across dimensions and OR within one; a phase
// named by several parts ORs their filters. IPv6 words are matched greedily
// across ':'; brackets disambiguate ("dns:[2620:fe::fe]:4").

import (
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"sort"
	"strings"
)

// filterWords: word → {dimension, canonical value}. Captive endpoint names
// (captive.go) join as providers in init.
var filterWords = map[string][2]string{
	"quad9": {"provider", "quad9"}, "q9": {"provider", "quad9"},
	"cloudflare": {"provider", "cloudflare"}, "cf": {"provider", "cloudflare"},
	"google": {"provider", "google"}, "opendns": {"provider", "opendns"}, "ipify": {"provider", "ipify"},
	"4": {"fam", "4"}, "v4": {"fam", "4"}, "6": {"fam", "6"}, "v6": {"fam", "6"},
	"gw": {"class", "gateway"}, "gateway": {"class", "gateway"}, "internet": {"class", "internet"},
	"system": {"class", "system"}, "sys": {"class", "system"}, "public": {"class", "public"},
	"lan": {"class", "lan"}, "tailnet": {"class", "tailnet"}, "ts": {"class", "tailnet"},
	"stub": {"class", "stub"}, "os": {"class", "os"}, "custom": {"class", "custom"},
	"tcp": {"kind", "tcp"}, "icmp": {"kind", "icmp"}, "captive": {"kind", "captive"},
	"lookup": {"kind", "lookup"}, "canary": {"kind", "canary"},
}

func init() {
	for n := range captiveEndpoints {
		filterWords[n] = [2]string{"provider", n}
	}
}

var dimOrder = []string{"provider", "fam", "class", "kind"}

// knownWords lists the filter words by dimension, for usage errors.
func knownWords() string {
	by := map[string][]string{}
	for w, dv := range filterWords {
		by[dv[0]] = append(by[dv[0]], w)
	}
	var parts []string
	for _, d := range dimOrder {
		sort.Strings(by[d])
		parts = append(parts, d+": "+strings.Join(by[d], " "))
	}
	return strings.Join(parts, "; ") + "; target: an IP; name: a hostname"
}

// probeAttrs: what a filter can see of a probe (or of a row, rowAttrs).
type probeAttrs struct{ provider, fam, class, kind, target string }

type dimSet map[string]bool

// Filter: one part's words. An empty dimension matches anything; a probe
// without a value in a filtered dimension does not match.
type Filter struct {
	Provider, Fam, Class, Kind dimSet
	Targets                    []string // canonical IPs
}

func (f Filter) empty() bool {
	return len(f.Provider)+len(f.Fam)+len(f.Class)+len(f.Kind)+len(f.Targets) == 0
}

func (f Filter) match(a probeAttrs) bool {
	in := func(s dimSet, v string) bool { return len(s) == 0 || s[v] }
	if !in(f.Provider, a.provider) || !in(f.Fam, a.fam) || !in(f.Class, a.class) || !in(f.Kind, a.kind) {
		return false
	}
	if len(f.Targets) == 0 {
		return true
	}
	for _, t := range f.Targets {
		if t == a.target {
			return true
		}
	}
	return false
}

func (f Filter) dim(d string) dimSet {
	return map[string]dimSet{"provider": f.Provider, "fam": f.Fam, "class": f.Class, "kind": f.Kind}[d]
}

var hostRe = regexp.MustCompile(`^[A-Za-z0-9_]([A-Za-z0-9_-]*[A-Za-z0-9_])?(\.[A-Za-z0-9_]([A-Za-z0-9_-]*[A-Za-z0-9_])?)+\.?$`)

// add classifies one word into the filter. It returns the word as a name
// when it is a hostname (names are not filters), or an error when unknown.
func (f *Filter) add(w string) (name string, err error) {
	if dv, ok := filterWords[strings.ToLower(w)]; ok {
		set := map[string]*dimSet{"provider": &f.Provider, "fam": &f.Fam, "class": &f.Class, "kind": &f.Kind}[dv[0]]
		if *set == nil {
			*set = dimSet{}
		}
		(*set)[dv[1]] = true
		return "", nil
	}
	if a, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(w, "["), "]")); err == nil {
		ip := a.Unmap().String()
		for _, t := range f.Targets {
			if t == ip {
				return "", nil
			}
		}
		f.Targets = append(f.Targets, ip)
		return "", nil
	}
	if strings.Contains(w, ".") && hostRe.MatchString(w) {
		return w, nil
	}
	return "", fmt.Errorf("unknown filter word %q (known — %s)", w, knownWords())
}

func (f Filter) String() string {
	var ws []string
	for _, d := range dimOrder {
		var vs []string
		for v := range f.dim(d) {
			vs = append(vs, v)
		}
		sort.Strings(vs)
		ws = append(ws, vs...)
	}
	for _, t := range f.Targets {
		if strings.Contains(t, ":") {
			t = "[" + t + "]"
		}
		ws = append(ws, t)
	}
	return strings.Join(ws, ":")
}

// splitWords splits the words after PHASESEL on ':', rejoining the longest
// run that parses as an IPv6 address, or a bracketed one.
func splitWords(s string) ([]string, error) {
	raw := strings.Split(s, ":")
	var out []string
	for i := 0; i < len(raw); {
		if strings.HasPrefix(raw[i], "[") {
			j := i
			for j < len(raw) && !strings.HasSuffix(raw[j], "]") {
				j++
			}
			if j == len(raw) {
				return nil, fmt.Errorf("unclosed '[' in %q", s)
			}
			out = append(out, strings.Join(raw[i:j+1], ":"))
			i = j + 1
			continue
		}
		next := i + 1
		for j := len(raw); j > i+1; j-- {
			if a, err := netip.ParseAddr(strings.Join(raw[i:j], ":")); err == nil && a.Is6() {
				next = j
				break
			}
		}
		out = append(out, strings.Join(raw[i:next], ":"))
		i = next
	}
	return out, nil
}

// phaseVocab: the values each phase's probes can carry, per dimension. A part
// with an empty PHASESEL selects the phases that admit every dimension it
// filters on ("target": the phase takes IP targets; "name": it resolves names).
var phaseVocab = map[string]map[string]dimSet{
	"reach": {
		"provider": captiveProviders(dimSet{"quad9": true, "cloudflare": true, "google": true}),
		"fam":      {"4": true, "6": true},
		"class":    {"internet": true, "gateway": true},
		"kind":     {"tcp": true, "icmp": true, "captive": true},
		"target":   {},
	},
	"dns": {
		"provider": {"quad9": true, "cloudflare": true, "google": true},
		"fam":      {"4": true, "6": true},
		"class":    {"system": true, "public": true, "lan": true, "tailnet": true, "stub": true, "os": true, "custom": true},
		"kind":     {"lookup": true, "canary": true},
		"target":   {},
		"name":     {},
	},
	"pub": {
		"provider": {"cloudflare": true, "opendns": true, "google": true, "ipify": true},
		"fam":      {"4": true, "6": true},
		"target":   {},
	},
	"arp": {
		"fam":    {"4": true, "6": true},
		"class":  {"gateway": true},
		"target": {},
	},
}

func captiveProviders(s dimSet) dimSet {
	for n := range captiveEndpoints {
		s[n] = true
	}
	return s
}

func admits(phase string, f Filter, names bool) bool {
	v := phaseVocab[phase]
	for _, d := range dimOrder {
		if len(f.dim(d)) == 0 {
			continue
		}
		hit := false
		for w := range f.dim(d) {
			hit = hit || v[d][w]
		}
		if !hit {
			return false
		}
	}
	if _, ok := v["target"]; len(f.Targets) > 0 && !ok {
		return false
	}
	if _, ok := v["name"]; names && !ok {
		return false
	}
	return true
}

// Part: one comma-separated part of the token.
type Part struct {
	Phases   []string // canonical order
	Filter   Filter
	Names    []string
	Escalate bool
}

// Selection: the parsed token. Filters holds, per phase, the OR of its parts'
// filters; a phase absent from Filters runs unfiltered.
type Selection struct {
	Phases  []string
	Parts   []Part
	Filters map[string][]Filter
	Names   []string
}

// allPhases: the default selection (no token): every phase, unfiltered.
func allPhases() *Selection {
	return &Selection{Phases: phaseOrder, Parts: []Part{{Phases: phaseOrder}}, Filters: map[string][]Filter{}}
}

// parseSelection: ok=false means tok is not selection-shaped (treat it as a
// name); ok=true with err means selection-shaped but invalid (exit 3).
func parseSelection(tok string) (sel *Selection, ok bool, err error) {
	if tok == "" {
		return nil, false, nil
	}
	if _, e := netip.ParseAddr(strings.Trim(tok, "[]")); e == nil {
		return nil, false, nil // a bare address is a name, not a selection
	}
	sel = &Selection{Filters: map[string][]Filter{}}
	want, open := map[string]bool{}, map[string]bool{}
	var perr error
	for _, txt := range strings.Split(tok, ",") {
		body, esc := strings.CutSuffix(txt, "+")
		ps, rest, hasColon := strings.Cut(body, ":")
		p := Part{Escalate: esc}
		if ps == "" && !hasColon {
			return nil, false, nil // "", "+", or an empty part
		}
		if ps != "" {
			phases, okp, e := parsePhases(ps)
			if !okp {
				return nil, false, nil
			}
			if e != nil && perr == nil {
				perr = e
			}
			p.Phases = phases
		}
		if rest != "" {
			words, e := splitWords(rest)
			if e != nil && perr == nil {
				perr = e
			}
			for _, w := range words {
				if w == "" {
					if perr == nil {
						perr = fmt.Errorf("empty filter word in %q", txt)
					}
					continue
				}
				name, e := p.Filter.add(w)
				if e != nil && perr == nil {
					perr = e
				}
				if name != "" {
					p.Names = append(p.Names, name)
				}
			}
		}
		if ps == "" {
			for _, ph := range phaseOrder {
				if admits(ph, p.Filter, len(p.Names) > 0) {
					p.Phases = append(p.Phases, ph)
				}
			}
			if len(p.Phases) == 0 { // nothing can match: run them all and let the verdict say so
				p.Phases = phaseOrder
			}
		}
		for _, ph := range p.Phases {
			want[ph] = true
			if p.Filter.empty() {
				open[ph] = true
			} else {
				sel.Filters[ph] = append(sel.Filters[ph], p.Filter)
			}
		}
		sel.Names = append(sel.Names, p.Names...)
		sel.Parts = append(sel.Parts, p)
	}
	for ph := range open {
		delete(sel.Filters, ph)
	}
	for _, ph := range phaseOrder {
		if want[ph] {
			sel.Phases = append(sel.Phases, ph)
		}
	}
	if perr != nil {
		return nil, true, perr
	}
	return sel, true, nil
}

// String renders the selection for -vv and tests: each phase with its
// filters ('|' = OR), the names, and '+FIRST' per escalating part.
func (s *Selection) String() string {
	if s == nil {
		return "-"
	}
	var out []string
	for _, ph := range s.Phases {
		x := ph
		var fs []string
		for _, f := range s.Filters[ph] {
			fs = append(fs, f.String())
		}
		if len(fs) > 0 {
			x += ":" + strings.Join(fs, "|")
		}
		out = append(out, x)
	}
	if len(s.Names) > 0 {
		out = append(out, "name="+strings.Join(s.Names, ","))
	}
	for _, p := range s.Parts {
		if p.Escalate && len(p.Phases) > 0 {
			out = append(out, "+"+p.Phases[0])
		}
	}
	return strings.Join(out, " ")
}

// want is the single filter predicate: does phase want a probe with these
// attributes? Phases without filters (and Opts without a selection) want all.
func (o *Opts) want(phase string, a probeAttrs) bool {
	if o.Sel == nil {
		return true
	}
	fs, ok := o.Sel.Filters[phase]
	if !ok {
		return true
	}
	for _, f := range fs {
		if f.match(a) {
			return true
		}
	}
	return false
}

// overrides: the IP targets named for phase; they join the phase's candidates
// even when the profile doesn't list them.
func (o *Opts) overrides(phase string) []string {
	if o.Sel == nil {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	for _, f := range o.Sel.Filters[phase] {
		for _, t := range f.Targets {
			if !seen[t] {
				seen[t] = true
				out = append(out, t)
			}
		}
	}
	return out
}

// pulled: the providers named for phase; their known targets (and captive
// endpoints, pub methods) join the candidates even when the profile lacks them.
func (o *Opts) pulled(phase string) dimSet {
	out := dimSet{}
	if o.Sel == nil {
		return out
	}
	for _, f := range o.Sel.Filters[phase] {
		for p := range f.Provider {
			out[p] = true
		}
	}
	return out
}

// rowAttrs reads a row's filter attributes back, matching what its spawn site
// used: the family falls back to the target's, the target is the bare IP.
func rowAttrs(x Result) probeAttrs {
	a := probeAttrs{provider: x.Provider, fam: x.Fam, class: x.Class, kind: x.Kind}
	tgt := strings.TrimSuffix(x.Target, "/tcp")
	if h, _, err := net.SplitHostPort(tgt); err == nil {
		tgt = h
	}
	if ip, err := netip.ParseAddr(tgt); err == nil {
		a.target = ip.WithZone("").Unmap().String()
	}
	switch {
	case x.Section == "reach" && x.Kind == "captive":
		a.class = ""
	case x.Section == "pub":
		a.class, a.kind = "", ""
	case x.Section == "arp":
		a.class, a.kind = "gateway", ""
	}
	if a.fam == "" && a.target != "" {
		a.fam = famOf(a.target)
	}
	return a
}

// wantRow is the defensive filter on rows, behind the spawn-time one: a probe
// site that missed Opts.want still can't print a filtered row. The arp
// neighbour table is never filtered.
func (o *Opts) wantRow(x Result) bool {
	if x.Section == "arp" && x.Kind != "gateway" {
		return true
	}
	return o.want(x.Section, rowAttrs(x))
}
