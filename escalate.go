package main

// Escalation (docs/specs/cli.md § Selection, Escalation): a part marked '+'
// (or every part, with the escalate setting) that has a failing row triggers
// a second pass over every phase before the part's first phase, unfiltered,
// skipping phases the first pass already ran. The second pass starts only
// once the first has finished, and has its own cap.

// escalation decides the second pass: the selected phases whose failure
// triggered it, and the phases it runs, both in canonical order.
func escalation(sel *Selection, always bool, rs []Result) (failed, more []string) {
	if sel == nil {
		return nil, nil
	}
	bad := map[string]bool{}
	for _, x := range rs {
		if x.Status == Fail {
			bad[x.Section] = true
		}
	}
	ran := map[string]bool{}
	for _, ph := range sel.Phases {
		ran[ph] = true
	}
	isFailed, isMore := map[string]bool{}, map[string]bool{}
	for _, p := range sel.Parts {
		if (!p.Escalate && !always) || len(p.Phases) == 0 {
			continue
		}
		hit := false
		for _, ph := range p.Phases {
			if bad[ph] {
				hit, isFailed[ph] = true, true
			}
		}
		if !hit {
			continue
		}
		for _, ph := range phaseOrder[:phaseIndex(p.Phases[0])] {
			if !ran[ph] {
				isMore[ph] = true
			}
		}
	}
	if len(isMore) == 0 {
		return nil, nil
	}
	for _, ph := range phaseOrder {
		if isFailed[ph] {
			failed = append(failed, ph)
		}
		if isMore[ph] {
			more = append(more, ph)
		}
	}
	return failed, more
}

// withPhases copies o for a set of selected phases.
func (o *Opts) withPhases(phases []string, sel *Selection) *Opts {
	c := *o
	c.Phases, c.Sel = phases, sel
	c.Sections = map[string]bool{}
	for _, p := range phases {
		c.Sections[p] = true
	}
	c.Run = withDeps(phases)
	return &c
}

// pass: the Opts of the second pass: the given phases, unfiltered.
func (o *Opts) pass(phases []string) *Opts {
	return o.withPhases(phases, &Selection{Phases: phases, Parts: []Part{{Phases: phases}}, Filters: map[string][]Filter{}})
}

// union: the combined view of both passes, for the verdict and history. It
// keeps the first pass's selection, so its filters still explain empty phases.
func (o *Opts) union(more []string) *Opts {
	want := map[string]bool{}
	for _, p := range append(append([]string(nil), o.Phases...), more...) {
		want[p] = true
	}
	var phases []string
	for _, p := range phaseOrder {
		if want[p] {
			phases = append(phases, p)
		}
	}
	return o.withPhases(phases, o.Sel)
}
