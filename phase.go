package main

// Phases: canonical order, implicit dependencies, and the selection-token grammar
// (docs/specs/cli.md § Selection): "dns", "reach,dns", "..pub", "net..", "dns..net".

import (
	"fmt"
	"strings"
)

var phaseOrder = []string{"reach", "dns", "pub", "net", "wifi", "arp"}

// phaseNeeds: gathered silently when a phase is selected without them.
var phaseNeeds = map[string][]string{
	"reach": {"net"}, // gateway ping
	"dns":   {"net"}, // DHCP-offered, tailnet, stub servers
	"arp":   {"net"}, // gateway IP + interface
}

var phaseAlias = map[string]string{"info": "net"}

func phaseIndex(p string) int {
	for i, q := range phaseOrder {
		if q == p {
			return i
		}
	}
	return -1
}

func canonPhase(p string) (string, bool) {
	if a, ok := phaseAlias[p]; ok {
		p = a
	}
	return p, phaseIndex(p) >= 0
}

// parsePhases: ok=false means tok is not phase-shaped (treat it as a name);
// ok=true with err means phase-shaped but invalid (e.g. a reversed range).
func parsePhases(tok string) (sel []string, ok bool, err error) {
	if tok == "" {
		return nil, false, nil
	}
	want := map[string]bool{}
	for _, part := range strings.Split(tok, ",") {
		lo, hi, isRange := strings.Cut(part, "..")
		if !isRange {
			p, okp := canonPhase(part)
			if !okp {
				return nil, false, nil
			}
			want[p] = true
			continue
		}
		i, j := 0, len(phaseOrder)-1
		if lo != "" {
			p, okp := canonPhase(lo)
			if !okp {
				return nil, false, nil
			}
			i = phaseIndex(p)
		}
		if hi != "" {
			p, okp := canonPhase(hi)
			if !okp {
				return nil, false, nil
			}
			j = phaseIndex(p)
		}
		if i > j {
			err = fmt.Errorf("phase range %q runs backwards (order: %s)", part, strings.Join(phaseOrder, ","))
		}
		for k := i; k <= j; k++ {
			want[phaseOrder[k]] = true
		}
	}
	for _, p := range phaseOrder {
		if want[p] {
			sel = append(sel, p)
		}
	}
	return sel, true, err
}

func needsNet(ph string) bool {
	for _, n := range phaseNeeds[ph] {
		if n == "net" {
			return true
		}
	}
	return false
}

// withDeps returns the selected phases plus everything they need, transitively.
func withDeps(sel []string) map[string]bool {
	out := map[string]bool{}
	var add func(string)
	add = func(p string) {
		if out[p] {
			return
		}
		out[p] = true
		for _, n := range phaseNeeds[p] {
			add(n)
		}
	}
	for _, p := range sel {
		add(p)
	}
	return out
}

// expandV rewrites -vv / -vvv into repeated -v so the stdlib flag package can count them.
func expandV(args []string) []string {
	var out []string
	for _, a := range args {
		if len(a) > 2 && a[0] == '-' && a[1] == 'v' && strings.Trim(a[1:], "v") == "" {
			for range a[1:] {
				out = append(out, "-v")
			}
			continue
		}
		out = append(out, a)
	}
	return out
}

// countFlag: a bool-style flag that counts repetitions (-v -v -v).
type countFlag int

func (c *countFlag) String() string   { return fmt.Sprint(int(*c)) }
func (c *countFlag) IsBoolFlag() bool { return true }
func (c *countFlag) Set(v string) error {
	if b, ok := parseBool(v); ok && !b {
		*c = 0
		return nil
	}
	*c++
	return nil
}
