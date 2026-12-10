package main

import (
	"testing"
	"time"
)

// A phase's done sentinel arrives after every row of that phase, and only once
// the phase is sealed — even if its probe count touched zero earlier.
func TestRunnerPhaseDone(t *testing.T) {
	r := newRunner(&Opts{})
	got := []string{}
	done := make(chan struct{})
	go func() {
		for x := range r.out {
			if x.Kind == phaseDoneKind {
				got = append(got, "done:"+x.Section)
			} else {
				got = append(got, x.Section)
			}
		}
		close(done)
	}()
	r.spawnIn("dns", func() { r.emit(Result{Section: "dns"}) })
	time.Sleep(10 * time.Millisecond) // count hits zero before seal
	r.spawnIn("dns", func() { time.Sleep(5 * time.Millisecond); r.emit(Result{Section: "dns"}) })
	r.seal("dns")
	r.seal("pub") // nothing ran: done immediately
	r.seal("pub") // idempotent
	r.wg.Wait()
	close(r.out)
	<-done
	want := map[string]int{"dns": 2, "done:dns": 1, "done:pub": 1}
	n := map[string]int{}
	for _, g := range got {
		n[g]++
	}
	for k, v := range want {
		if n[k] != v {
			t.Errorf("%s: got %d, want %d (all: %v)", k, n[k], v, got)
		}
	}
	if got[len(got)-1] != "done:dns" && got[len(got)-2] != "done:dns" {
		t.Errorf("done:dns must follow both dns rows: %v", got)
	}
}
