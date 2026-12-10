package main

// The reorder buffer (docs/specs/cli.md § Order). Probes all start at once and
// report whenever they finish; only the printing is reordered. Rows are held per
// phase and released in canonical phase order, each phase once its own done
// sentinel and those of every earlier selected phase have arrived.

import (
	"context"
	"sort"
)

// kindRank: the fixed row order within each phase; unknown kinds go last.
var kindRank = map[string][]string{
	"reach": {"tcp", "icmp", "captive"},
	"dns":   {"lookup", "canary"},
	"net":   {"iface", "route", "dhcp", "dnscfg"},
}

var classRank = []string{"internet", "gateway", "system", "public", "lan", "tailnet", "stub", "os", "custom"}

func rankOf(list []string, v string) int {
	for i, s := range list {
		if s == v {
			return i
		}
	}
	return len(list)
}

// rowLess is the deterministic within-phase order: kind, class, family, name, target.
func rowLess(a, b Result) bool {
	if ka, kb := rankOf(kindRank[a.Section], a.Kind), rankOf(kindRank[b.Section], b.Kind); ka != kb {
		return ka < kb
	}
	if a.Kind != b.Kind { // two unknown kinds
		return a.Kind < b.Kind
	}
	if ca, cb := rankOf(classRank, a.Class), rankOf(classRank, b.Class); ca != cb {
		return ca < cb
	}
	if a.Class != b.Class {
		return a.Class < b.Class
	}
	if a.Fam != b.Fam {
		return a.Fam < b.Fam // "4" before "6"
	}
	if a.Name != b.Name {
		return a.Name < b.Name
	}
	return a.Target < b.Target
}

// orderer is not safe for concurrent use: feed it from the single consumer goroutine.
type orderer struct {
	phases  []string // selected, canonical order
	out     func(Result)
	through bool // arrival order, or flushed: print at once
	buf     map[string][]Result
	done    map[string]bool
	next    int // index of the first phase not yet released
}

func newOrderer(phases []string, arrival bool, out func(Result)) *orderer {
	return &orderer{phases: phases, out: out, through: arrival,
		buf: map[string][]Result{}, done: map[string]bool{}}
}

// add takes a row or a phase-done sentinel.
func (d *orderer) add(x Result) {
	if x.Kind == phaseDoneKind {
		if !d.through {
			d.done[x.Section] = true
			d.release(false)
		}
		return
	}
	if d.through || !d.pending(x.Section) {
		d.out(x)
		return
	}
	d.buf[x.Section] = append(d.buf[x.Section], x)
}

// pending: the phase is selected and not yet released.
func (d *orderer) pending(ph string) bool {
	for _, p := range d.phases[d.next:] {
		if p == ph {
			return true
		}
	}
	return false
}

// flush releases everything still buffered, in phase order; later rows print at once.
// Used at the cap or on Ctrl-C, and when the row stream ends.
func (d *orderer) flush() {
	d.release(true)
	d.through = true
}

func (d *orderer) release(all bool) {
	for d.next < len(d.phases) {
		ph := d.phases[d.next]
		if !all && !d.done[ph] {
			return
		}
		rs := d.buf[ph]
		sort.SliceStable(rs, func(i, j int) bool { return rowLess(rs[i], rs[j]) })
		for _, x := range rs {
			d.out(x)
		}
		delete(d.buf, ph)
		d.next++
	}
}

// consume drains the runner's stream: rows of unselected sections are dropped,
// the rest print through an orderer (phase or arrival order, per o.Order).
// When ctx ends (Ctrl-C or the overall cap) the buffer flushes at once and
// later rows print as they come. It returns the rows in arrival order.
func consume(ctx context.Context, in <-chan Result, o *Opts, out func(Result)) []Result {
	d := newOrderer(o.Phases, o.Order == "arrival", out)
	var rs []Result
	stop := ctx.Done()
	for {
		select {
		case x, ok := <-in:
			if !ok {
				d.flush()
				return rs
			}
			if x.Kind != phaseDoneKind {
				if !o.Sections[x.Section] || !o.wantRow(x) {
					continue
				}
				rs = append(rs, x)
			}
			d.add(x)
		case <-stop:
			d.flush()
			stop = nil
		}
	}
}
