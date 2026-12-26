package app

// The selection token (docs/specs/cli.md § Selection, Probe filters and
// Escalation):
//
//	selection = part *( "," part )                  ; ',' outside ( ) only
//	part      = [ phases ] [ "(" param *( "," param ) ")" ] *( ":" facet ) [ "+" ]
//	facet     = word | "(" word *( "," word ) ")"   ; alternatives within ONE dimension
//
// phases is a phase or a range (phase.go); empty with a ':' means every phase
// the words can apply to. Parameters follow a single phase only; today only
// dns takes them, as record types. A word is a provider, family, class, kind
// or transport (filterWords, then phaseWords: the phase on the left decides
// what a word means, so tcp is a kind in reach and a transport in dns), an IP
// (a target that overrides the profile's), or a hostname (a name to resolve). ':' narrows: facets AND across dimensions, and each
// dimension appears once per part (a second word is a usage error suggesting
// the group form); a group ORs within its dimension. A phase named by several
// parts ORs their filters. IPv6 words are matched greedily across ':';
// brackets disambiguate ("dns:[2620:fe::fe]:v4").

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"sort"
	"strings"

	"github.com/mcint/netcheck/internal/dnswire"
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

// phaseWords: words whose meaning depends on the phase, looked up before
// filterWords. A word found only here is unknown in every other phase.
var phaseWords = map[string]map[string][2]string{
	"dns": {
		"udp": {"transport", "udp"}, "tcp": {"transport", "tcp"},
		"dot": {"transport", "dot"}, "doh": {"transport", "doh"},
	},
}

func init() {
	for n := range captiveEndpoints {
		filterWords[n] = [2]string{"provider", n}
	}
}

var dimOrder = []string{"provider", "fam", "class", "kind", "transport"}

// dimNoun: a dimension as error messages name it, singular and plural.
var dimNoun = map[string][2]string{
	"provider": {"provider", "providers"}, "fam": {"family", "families"}, "class": {"class", "classes"},
	"kind": {"kind", "kinds"}, "transport": {"transport", "transports"}, "target": {"target", "targets"}, "name": {"name", "names"},
}

// knownWords lists the filter words by dimension, for usage errors. The
// family is spelled v4/v6; 4 and 6 are listed as aliases.
func knownWords() string {
	by := map[string][]string{}
	for w, dv := range filterWords {
		if dv[0] == "fam" && !strings.HasPrefix(w, "v") {
			continue
		}
		by[dv[0]] = append(by[dv[0]], w)
	}
	var parts []string
	for _, d := range dimOrder {
		if len(by[d]) == 0 {
			continue
		}
		sort.Strings(by[d])
		s := dimNoun[d][0] + ": " + strings.Join(by[d], " ")
		if d == "fam" {
			s += " (aliases 4 6)"
		}
		parts = append(parts, s)
	}
	for _, ph := range phaseOrder {
		scoped := map[string][]string{}
		for w, dv := range phaseWords[ph] {
			scoped[dv[0]] = append(scoped[dv[0]], w)
		}
		for _, d := range dimOrder {
			if ws := scoped[d]; len(ws) > 0 {
				sort.Strings(ws)
				parts = append(parts, dimNoun[d][0]+" ("+ph+"): "+strings.Join(ws, " "))
			}
		}
	}
	return strings.Join(parts, "; ") + "; target: an IP; name: a hostname"
}

// probeAttrs: what a filter can see of a probe (or of a row, rowAttrs).
type probeAttrs struct{ provider, fam, class, kind, transport, target string }

type dimSet map[string]bool

// Filter: one part's words. An empty dimension matches anything; a probe
// without a value in a filtered dimension does not match.
type Filter struct {
	Provider, Fam, Class, Kind, Transport dimSet
	Targets                               []string // canonical IPs
}

func (f Filter) empty() bool {
	return len(f.Provider)+len(f.Fam)+len(f.Class)+len(f.Kind)+len(f.Transport)+len(f.Targets) == 0
}

func (f Filter) match(a probeAttrs) bool {
	in := func(s dimSet, v string) bool { return len(s) == 0 || s[v] }
	if !in(f.Provider, a.provider) || !in(f.Fam, a.fam) || !in(f.Class, a.class) || !in(f.Kind, a.kind) || !in(f.Transport, a.transport) {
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
	return map[string]dimSet{"provider": f.Provider, "fam": f.Fam, "class": f.Class, "kind": f.Kind, "transport": f.Transport}[d]
}

var hostRe = regexp.MustCompile(`^[A-Za-z0-9_]([A-Za-z0-9_-]*[A-Za-z0-9_])?(\.[A-Za-z0-9_]([A-Za-z0-9_-]*[A-Za-z0-9_])?)+\.?$`)

// scopeError: a word known in some phases, used in another (reach:doh).
type scopeError struct {
	word, phase, dim string
	valid            []string
}

func (e *scopeError) Error() string {
	return fmt.Sprintf("%s has no %q: it is a %s in %s", e.phase, e.word, dimNoun[e.dim][0], strings.Join(e.valid, ", "))
}

// classify names a word's dimension and canonical value outside any phase
// (phase-scoped words are unknown there).
func classify(w string) (dim, val string, err error) { return classifyIn("", w) }

// classifyIn names a word's dimension (provider, fam, class, kind, transport,
// target or name) and its canonical value as phase reads it, or errors when
// the word is unknown there. Phase-scoped words win over filterWords.
func classifyIn(phase, w string) (dim, val string, err error) {
	lw := strings.ToLower(w)
	if dv, ok := phaseWords[phase][lw]; ok {
		return dv[0], dv[1], nil
	}
	if dv, ok := filterWords[lw]; ok {
		return dv[0], dv[1], nil
	}
	var valid []string
	d := ""
	for _, ph := range phaseOrder {
		if dv, ok := phaseWords[ph][lw]; ok {
			valid, d = append(valid, ph), dv[0]
		}
	}
	if len(valid) > 0 {
		return "", "", &scopeError{word: w, phase: phase, dim: d, valid: valid}
	}
	if a, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(w, "["), "]")); err == nil {
		return "target", a.Unmap().String(), nil
	}
	if strings.Contains(w, ".") && hostRe.MatchString(w) {
		return "name", w, nil
	}
	return "", "", fmt.Errorf("unknown filter word %q (known — %s)", w, knownWords())
}

// add classifies one word into the filter. It returns the word as a name
// when it is a hostname (names are not filters), or an error when unknown.
func (f *Filter) add(w string) (name string, err error) {
	dim, val, err := classify(w)
	if err != nil {
		return "", err
	}
	f.put(dim, val)
	if dim == "name" {
		return val, nil
	}
	return "", nil
}

func (f *Filter) put(dim, val string) {
	switch dim {
	case "name":
	case "target":
		for _, t := range f.Targets {
			if t == val {
				return
			}
		}
		f.Targets = append(f.Targets, val)
	default:
		set := map[string]*dimSet{"provider": &f.Provider, "fam": &f.Fam, "class": &f.Class, "kind": &f.Kind, "transport": &f.Transport}[dim]
		if *set == nil {
			*set = dimSet{}
		}
		(*set)[val] = true
	}
}

// String renders the filter in the grammar's own form: one facet per
// dimension, a group "(a,b)" for alternatives, families as v4/v6.
func (f Filter) String() string {
	var ws []string
	facet := func(vs []string) {
		if len(vs) == 1 {
			ws = append(ws, vs[0])
		} else if len(vs) > 1 {
			ws = append(ws, "("+strings.Join(vs, ",")+")")
		}
	}
	for _, d := range dimOrder {
		var vs []string
		for v := range f.dim(d) {
			if d == "fam" {
				v = "v" + v
			}
			vs = append(vs, v)
		}
		sort.Strings(vs)
		facet(vs)
	}
	var ts []string
	for _, t := range f.Targets {
		if strings.Contains(t, ":") {
			t = "[" + t + "]"
		}
		ts = append(ts, t)
	}
	facet(ts)
	return strings.Join(ws, ":")
}

// splitTop splits s on sep where it is outside ( ) and [ ]. open is the
// outermost bracket left unclosed, or 0.
func splitTop(s string, sep byte) (parts []string, open byte) {
	var stack []byte
	last := 0
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '(' || c == '[':
			stack = append(stack, c)
		case (c == ')' || c == ']') && len(stack) > 0:
			stack = stack[:len(stack)-1]
		case c == sep && len(stack) == 0:
			parts = append(parts, s[last:i])
			last = i + 1
		}
	}
	parts = append(parts, s[last:])
	if len(stack) > 0 {
		open = stack[0]
	}
	return parts, open
}

// splitWords splits the facets after the phases on ':' outside brackets and
// groups, rejoining the longest run of plain pieces that parses as an IPv6
// address.
func splitWords(s string) ([]string, error) {
	raw, open := splitTop(s, ':')
	if open != 0 {
		return nil, fmt.Errorf("unclosed '%c' in %q", open, s)
	}
	plain := func(p string) bool { return !strings.ContainsAny(p, "([") }
	var out []string
	for i := 0; i < len(raw); {
		next := i + 1
		for j := len(raw); j > i+1 && plain(raw[i]); j-- {
			ok := true
			for _, p := range raw[i:j] {
				ok = ok && plain(p)
			}
			if a, err := netip.ParseAddr(strings.Join(raw[i:j], ":")); ok && err == nil && a.Is6() {
				next = j
				break
			}
		}
		out = append(out, strings.Join(raw[i:next], ":"))
		i = next
	}
	return out, nil
}

// groupWords: a facet's alternatives, the words of "(a,b)" or the word itself.
func groupWords(facet string) ([]string, error) {
	inner, ok := strings.CutPrefix(facet, "(")
	if !ok {
		return []string{facet}, nil
	}
	inner, ok = strings.CutSuffix(inner, ")")
	if !ok || strings.ContainsAny(inner, "()") {
		return nil, fmt.Errorf("bad group %q: write (a,b), one dimension", facet)
	}
	ws := strings.Split(inner, ",")
	for _, w := range ws {
		if w == "" {
			return nil, fmt.Errorf("empty word in group %q", facet)
		}
	}
	return ws, nil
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
		"provider":  {"quad9": true, "cloudflare": true, "google": true},
		"fam":       {"4": true, "6": true},
		"class":     {"system": true, "public": true, "lan": true, "tailnet": true, "stub": true, "os": true, "custom": true},
		"kind":      {"lookup": true, "canary": true},
		"transport": {"udp": true, "tcp": true, "dot": true, "doh": true},
		"target":    {},
		"name":      {},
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

// Part: one comma-separated part of the token. Its words mean what each of
// its phases reads them as, so the filter is per phase.
type Part struct {
	Phases   []string // canonical order
	Params   []string // phase parameters; for dns, canonical record types
	Filters  map[string]Filter
	Names    []string
	Escalate bool
}

// Selection: the parsed token. Filters holds, per phase, the OR of its parts'
// filters; a phase absent from Filters runs unfiltered. Types is the union of
// the dns parts' record types, in the order given; empty means the default
// combined A+AAAA lookup.
type Selection struct {
	Phases  []string
	Parts   []Part
	Filters map[string][]Filter
	Names   []string
	Types   []string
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
	parts, _ := splitTop(tok, ',')
	for _, txt := range parts {
		p, isSel, e := parsePart(txt)
		if !isSel {
			return nil, false, nil // "", "+", an empty part, or not phase-shaped
		}
		if e != nil && perr == nil {
			perr = e
		}
		for _, t := range p.Params {
			if !contains(sel.Types, t) {
				sel.Types = append(sel.Types, t)
			}
		}
		for _, ph := range p.Phases {
			want[ph] = true
			if f := p.Filters[ph]; f.empty() {
				open[ph] = true
			} else {
				sel.Filters[ph] = append(sel.Filters[ph], f)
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

// parsePart parses one part: [phases][(params)][:facet…][+]. isSel=false
// means it is not selection-shaped (the token is a name).
func parsePart(txt string) (p Part, isSel bool, err error) {
	body, esc := strings.CutSuffix(txt, "+")
	p.Escalate = esc
	head, tail := body, ""
	if i := strings.IndexAny(body, ":("); i >= 0 {
		head, tail = body[:i], body[i:]
	}
	if head == "" && tail == "" {
		return p, false, nil
	}
	fail := func(e error) {
		if err == nil {
			err = e
		}
	}
	if head != "" {
		phases, okp, e := parsePhases(head)
		if !okp {
			return p, false, nil
		}
		if e != nil {
			fail(e)
		}
		p.Phases = phases
	}
	lead := head // the text before the facets, for suggestions
	if strings.HasPrefix(tail, "(") {
		end := strings.IndexByte(tail, ')')
		if end < 0 {
			return p, true, fmt.Errorf("unclosed '(' in %q", txt)
		}
		params := tail[1:end]
		lead, tail = head+tail[:end+1], tail[end+1:]
		switch {
		case head == "":
			fail(fmt.Errorf("parameters go directly after a single phase: write dns%s", lead))
		case strings.Contains(head, ".."):
			fail(fmt.Errorf("parameters go directly after a single phase, not %s", head))
		case p.Phases[0] != "dns":
			fail(fmt.Errorf("%s takes no parameters (only dns does: record types)", p.Phases[0]))
		default:
			for _, t := range strings.Split(params, ",") {
				_, canon, ok := dnswire.LookupType(t)
				if !ok {
					fail(fmt.Errorf("unknown record type %q (known — %s)", t, dnswire.TypeNames()))
					continue
				}
				if !contains(p.Params, canon) {
					p.Params = append(p.Params, canon)
				}
			}
		}
	}
	if tail != "" && !strings.HasPrefix(tail, ":") {
		fail(fmt.Errorf("unexpected %q after %s in %q", tail, lead, txt))
		return p, true, err
	}
	rest := strings.TrimPrefix(tail, ":")
	var facets []string
	if rest != "" {
		fs, e := splitWords(rest)
		if e != nil {
			fail(e)
			return p, true, err
		}
		if fs[len(fs)-1] == "" { // a trailing ':' is ignored
			fs = fs[:len(fs)-1]
		}
		facets = fs
	}
	p.Filters = map[string]Filter{}
	plus := ""
	if esc {
		plus = "+"
	}
	if len(p.Phases) > 0 {
		for _, ph := range p.Phases {
			f, names, e := facetFilter(ph, facets, lead, plus)
			if e != nil {
				fail(e)
			}
			p.Filters[ph], p.Names = f, names
		}
		return p, true, err
	}
	// A leading ':': every phase that knows the words and whose rows can carry
	// them. A word unknown to a phase rules that phase out; any other error
	// stands.
	var known []string
	var scopeErr error
	for _, ph := range phaseOrder {
		f, names, e := facetFilter(ph, facets, lead, plus)
		var se *scopeError
		switch {
		case errors.As(e, &se):
			if scopeErr == nil {
				scopeErr = e
			}
			continue
		case e != nil:
			fail(e)
			return p, true, err
		}
		known = append(known, ph)
		p.Filters[ph], p.Names = f, names
		if admits(ph, f, len(names) > 0) {
			p.Phases = append(p.Phases, ph)
		}
	}
	switch {
	case len(known) == 0:
		fail(scopeErr)
	case len(p.Phases) == 0: // nothing can match: run them all and let the verdict say so
		p.Phases = known
	}
	return p, true, err
}

// facetFilter reads a part's facets as phase reads them. lead and plus
// rebuild the part for the one-dimension-once suggestion.
func facetFilter(phase string, facets []string, lead, plus string) (f Filter, names []string, err error) {
	fail := func(e error) {
		if err == nil {
			err = e
		}
	}
	used := map[string]int{} // dimension → index of the facet that set it
	for j, fc := range facets {
		if fc == "" {
			fail(fmt.Errorf("empty filter word in %q", lead+":"+strings.Join(facets, ":")+plus))
			continue
		}
		ws, e := groupWords(fc)
		if e != nil {
			fail(e)
			continue
		}
		dim, vals, bad := "", []string(nil), false
		for _, w := range ws {
			d, v, e := classifyIn(phase, w)
			switch {
			case e != nil:
				fail(e)
				bad = true
			case dim != "" && d != dim:
				fail(fmt.Errorf("%s mixes a %s and a %s; a group holds alternatives within one dimension", fc, dimNoun[dim][0], dimNoun[d][0]))
				bad = true
			}
			dim, vals = d, append(vals, v)
		}
		if bad {
			continue
		}
		if i, dup := used[dim]; dup {
			prev, _ := groupWords(facets[i])
			sugg := append([]string(nil), facets[:j]...)
			sugg[i] = "(" + strings.Join(append(prev, ws...), ",") + ")"
			sugg = append(sugg, facets[j+1:]...)
			fail(fmt.Errorf("%s and %s are both %s; write %s:%s%s", facets[i], fc, dimNoun[dim][1], lead, strings.Join(sugg, ":"), plus))
			continue
		}
		used[dim] = j
		for _, v := range vals {
			f.put(dim, v)
			if dim == "name" {
				names = append(names, v)
			}
		}
	}
	return f, names, err
}

// String renders the selection for -vv and tests: each phase with its
// filters ('|' = OR), the names, and '+FIRST' per escalating part.
// String renders the canonical selection token: it parses back to itself
// (examples_test.go TestExamplesCanonicalRoundTrip), so -vv output can be
// pasted as input. Phases expand to an explicit comma list in canonical order;
// each filter becomes its own part; hostname words ride on dns parts; + marks
// the parts that escalate.
func (s *Selection) String() string {
	if s == nil {
		return "-"
	}
	esc := map[string]bool{}
	for _, p := range s.Parts {
		if p.Escalate && len(p.Phases) > 0 {
			esc[p.Phases[0]] = true
		}
	}
	var out []string
	for _, ph := range s.Phases {
		base := ph
		if ph == "dns" && len(s.Types) > 0 {
			base += "(" + strings.Join(s.Types, ",") + ")"
		}
		name := ""
		if ph == "dns" && len(s.Names) == 1 {
			name = ":" + s.Names[0]
		} else if ph == "dns" && len(s.Names) > 1 {
			name = ":(" + strings.Join(s.Names, ",") + ")"
		}
		suffix := ""
		if esc[ph] {
			suffix = "+"
		}
		fs := s.Filters[ph]
		if len(fs) == 0 {
			out = append(out, base+name+suffix)
			continue
		}
		for _, f := range fs {
			x := base
			if fsx := f.String(); fsx != "" {
				x += ":" + fsx
			}
			out = append(out, x+name+suffix)
		}
	}
	return strings.Join(out, ",")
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
	a := probeAttrs{provider: x.Provider, fam: x.Fam, class: x.Class, kind: x.Kind, transport: x.Transport}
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
