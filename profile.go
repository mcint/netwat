package main

// Profiles (docs/specs/cli.md § Selection): which public destinations a run
// touches. A profile holds the reach targets (ICMP + TCP:443) and the public
// DNS resolvers queried directly. The system, LAN, tailnet and stub resolvers
// are not part of a profile: every profile includes them.
//
// Built-ins: "quick" (the default) and "all" (`check`). Named profiles come
// from config.json "profiles.<name>":
//
//	{
//	  "profiles": {
//	    "home": {
//	      "extends": "quick",                       // optional: built-in or named; default: start empty
//	      "reach":   ["google=8.8.8.8", "1.1.1.1"], // optional: [label=]ip, appended to the base
//	      "dns":     ["quad9=2620:fe::fe"]          // optional: [label=]ip, appended to the base
//	    }
//	  }
//	}
//
// Entries are appended after the base's and deduped by IP (the first wins).
// The family comes from the address. Without a label, a known public IP gets
// its provider's name and anything else is labelled by its IP. A config
// profile may reuse a built-in name ("quick": {"extends": "quick", …}): the
// self-reference means the built-in. Unknown keys, bad IPs, unknown names and
// cycles are usage errors (exit 3).

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"runtime"
	"strings"
)

type Profile struct {
	Name       string
	Reach      []target
	DNS        []target
	Captive    []string // captive endpoint names (captive.go); empty = platform default
	Transports []string // dns transports added for the public resolvers (all: dot, doh); udp always runs
}

var (
	quad9v4   = target{"quad9", "9.9.9.9", "4"}
	quad9v4b  = target{"quad9", "149.112.112.112", "4"}
	quad9v6   = target{"quad9", "2620:fe::fe", "6"}
	cfv4      = target{"cloudflare", "1.1.1.1", "4"}
	cfv6      = target{"cloudflare", "2606:4700:4700::1111", "6"}
	googlev4  = target{"google", "8.8.8.8", "4"}
	googlev6  = target{"google", "2001:4860:4860::8888", "6"}
	allPublic = []target{quad9v4, quad9v4b, cfv4, googlev4, quad9v6, cfv6, googlev6}
)

// Quad9 first, by preference.
var builtinProfiles = map[string]Profile{
	// quick: one provider per family; redundant targets are noise while debugging
	"quick": {Name: "quick", Reach: []target{quad9v4, quad9v6}, DNS: []target{quad9v4, quad9v6}},
	"all":   {Name: "all", Reach: allPublic, DNS: allPublic, Transports: []string{"dot", "doh"}},
}

// knownLabel names well-known public resolvers for unlabelled profile entries.
var knownLabel = map[string]string{
	"9.9.9.9": "quad9", "149.112.112.112": "quad9", "9.9.9.10": "quad9", "2620:fe::fe": "quad9", "2620:fe::9": "quad9",
	"1.1.1.1": "cloudflare", "1.0.0.1": "cloudflare", "2606:4700:4700::1111": "cloudflare", "2606:4700:4700::1001": "cloudflare",
	"8.8.8.8": "google", "8.8.4.4": "google", "2001:4860:4860::8888": "google", "2001:4860:4860::8844": "google",
}

type profileDef struct {
	Extends string   `json:"extends"`
	Reach   []string `json:"reach"`
	DNS     []string `json:"dns"`
	Captive []string `json:"captive"`
}

// resolveProfile resolves name ("" means quick) against the built-ins and the
// config definitions, dropping IPv6 targets when no6 (-4) is set.
func resolveProfile(name string, defs map[string]json.RawMessage, no6 bool) (*Profile, error) {
	if name == "" {
		name = "quick"
	}
	p, err := resolveDef(name, defs, map[string]bool{})
	if err != nil {
		return nil, err
	}
	if no6 {
		p.Reach, p.DNS = only4(p.Reach), only4(p.DNS)
	}
	if len(p.Captive) == 0 {
		p.Captive = []string{captiveDefault(runtime.GOOS, nil)}
	}
	for _, c := range p.Captive {
		if _, ok := captiveEndpoints[c]; !ok {
			return nil, fmt.Errorf("profile %q: unknown captive endpoint %q (known: %s)", name, c, captiveNames())
		}
	}
	return p, nil
}

func resolveDef(name string, defs map[string]json.RawMessage, seen map[string]bool) (*Profile, error) {
	raw, ok := defs[name]
	if !ok || seen[name] {
		if b, ok := builtinProfiles[name]; ok {
			return &Profile{Name: name, Reach: append([]target(nil), b.Reach...), DNS: append([]target(nil), b.DNS...),
				Transports: append([]string(nil), b.Transports...)}, nil
		}
		if seen[name] {
			return nil, fmt.Errorf("profile %q: extends cycle", name)
		}
		return nil, fmt.Errorf("unknown profile %q (built-in: quick, all; named: config.json profiles)", name)
	}
	seen[name] = true
	var d profileDef
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&d); err != nil {
		return nil, fmt.Errorf("profile %q: %w", name, err)
	}
	p := &Profile{Name: name}
	if d.Extends != "" {
		base, err := resolveDef(d.Extends, defs, seen)
		if err != nil {
			return nil, err
		}
		p.Reach, p.DNS, p.Captive, p.Transports = base.Reach, base.DNS, base.Captive, base.Transports
	}
	if len(d.Captive) > 0 {
		p.Captive = d.Captive
	}
	var err error
	if p.Reach, err = appendTargets(name, p.Reach, d.Reach); err != nil {
		return nil, err
	}
	if p.DNS, err = appendTargets(name, p.DNS, d.DNS); err != nil {
		return nil, err
	}
	return p, nil
}

func appendTargets(profile string, base []target, entries []string) ([]target, error) {
	seen := map[string]bool{}
	for _, t := range base {
		seen[t.ip] = true
	}
	for _, e := range entries {
		label, ip, hasLabel := strings.Cut(e, "=")
		if !hasLabel {
			ip = label
		}
		a, err := netip.ParseAddr(strings.TrimSpace(ip))
		if err != nil {
			return nil, fmt.Errorf("profile %q: %q is not an IP address", profile, e)
		}
		ip = a.Unmap().String()
		if !hasLabel {
			label = knownLabel[ip]
			if label == "" {
				label = ip
			}
		}
		if seen[ip] {
			continue
		}
		seen[ip] = true
		fam := "4"
		if !a.Unmap().Is4() {
			fam = "6"
		}
		base = append(base, target{strings.TrimSpace(label), ip, fam})
	}
	return base, nil
}

// applyNo4: -6 keeps only IPv6 targets (the dual of resolveProfile's no6).
func applyNo4(p *Profile, no4 bool) {
	if p == nil || !no4 {
		return
	}
	p.Reach, p.DNS = onlyFam(p.Reach, "6"), onlyFam(p.DNS, "6")
}

func onlyFam(ts []target, fam string) []target {
	var out []target
	for _, t := range ts {
		if t.fam == fam {
			out = append(out, t)
		}
	}
	return out
}

func only4(ts []target) []target {
	var out []target
	for _, t := range ts {
		if t.fam == "4" {
			out = append(out, t)
		}
	}
	return out
}

// profile returns the resolved profile; runCheck sets o.Prof (and rejects
// unknown names), so the fallback only serves Opts built elsewhere.
func (o *Opts) profile() *Profile {
	if o.Prof != nil {
		return o.Prof
	}
	var defs map[string]json.RawMessage
	if o.Settings != nil {
		defs = o.Settings.Profiles
	}
	if p, err := resolveProfile(o.Profile, defs, o.No6); err == nil {
		applyNo4(p, o.No4)
		return p
	}
	p, _ := resolveProfile("quick", nil, o.No6)
	applyNo4(p, o.No4)
	return p
}
