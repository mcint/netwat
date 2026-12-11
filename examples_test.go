package main

import (
	"bytes"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite golden files under testdata/")

// TestExamples is the pre-registered intent for the selection grammar: every
// example in selectionExamples parses (or fails) exactly as the golden file
// says. The same table prints in `netcheck help select`.
// Refresh after an intended change: go test -run Examples -update
func TestExamples(t *testing.T) {
	var b bytes.Buffer
	for _, ex := range selectionExamples {
		b.WriteString(exampleGolden(ex) + "\n")
	}
	golden := filepath.Join("testdata", "examples.golden")
	if *update {
		if err := os.WriteFile(golden, b.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatalf("%v (create it with: go test -run Examples -update)", err)
	}
	if got := b.String(); got != string(want) {
		t.Errorf("examples drifted from %s (re-run with -update if intended)\n--- got\n%s--- want\n%s", golden, got, want)
	}
}

// The table must not lie about errors: Err examples fail, others parse.
func TestExamplesErrFlagHonest(t *testing.T) {
	for _, ex := range selectionExamples {
		_, ok, err := parseSelection(ex.Token)
		failed := !ok || err != nil
		if failed != ex.Err {
			t.Errorf("%q: Err=%v but parse ok=%v err=%v", ex.Token, ex.Err, ok, err)
		}
	}
}

// The canonical form round-trips: it parses back to itself (print∘parse is
// idempotent), so -vv output can be pasted as input.
func TestExamplesCanonicalRoundTrip(t *testing.T) {
	for _, ex := range selectionExamples {
		if ex.Err {
			continue
		}
		sel, _, _ := parseSelection(ex.Token)
		canon := sel.String()
		again, ok, err := parseSelection(canon)
		if !ok || err != nil {
			t.Errorf("%q → canonical %q does not parse: ok=%v err=%v", ex.Token, canon, ok, err)
			continue
		}
		if again.String() != canon {
			t.Errorf("%q → %q → %q: not idempotent", ex.Token, canon, again.String())
		}
	}
}

func TestNeedsQuoting(t *testing.T) {
	for tok, want := range map[string]bool{
		"dns:cf": false, "..pub": false, "dns+": false, "reach,dns": false,
		"dns(A)": true, "dns:(cf,quad9)": true, "dns:[2620:fe::fe]": true, "dns:cf?": true,
	} {
		if got := needsQuoting(tok); got != want {
			t.Errorf("needsQuoting(%q) = %v", tok, got)
		}
	}
}

func TestHelpSelectOrdersShellSafeFirst(t *testing.T) {
	var b bytes.Buffer
	helpSelect(&b)
	out := b.String()
	safe, quoted := strings.Index(out, "netcheck dns:cf "), strings.Index(out, "netcheck 'dns:(cf,quad9):v4'")
	if safe < 0 || quoted < 0 || safe > quoted {
		t.Errorf("shell-safe examples must come before quoted ones:\n%s", out)
	}
	if !strings.Contains(out, "usage error") {
		t.Errorf("help select should show what the errors look like:\n%s", out)
	}
}
