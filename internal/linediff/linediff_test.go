package linediff

import (
	"fmt"
	"math/rand"
	"strings"
	"testing"
)

func lines(s string) []string { return SplitLines(s) }

// apply checks an edit script against both inputs: keeping ' ' and '-' gives
// a, keeping ' ' and '+' gives b.
func apply(ops []lineOp) (a, b []string) {
	for _, o := range ops {
		if o.Kind != '+' {
			a = append(a, o.Text)
		}
		if o.Kind != '-' {
			b = append(b, o.Text)
		}
	}
	return
}

func TestDiffLinesMinimal(t *testing.T) {
	for _, c := range []struct {
		a, b  string
		edits int
	}{
		{"", "", 0},
		{"a\nb\nc\n", "a\nb\nc\n", 0},
		{"", "a\nb\n", 2},
		{"a\nb\n", "", 2},
		{"a\nb\nc\n", "a\nx\nc\n", 2},
		{"a\nb\nc\na\nb\nb\na\n", "c\nb\na\nb\na\nc\n", 5}, // Myers' paper example: D = 5
		{"x\na\nb\n", "a\nb\ny\n", 2},
	} {
		ops := diffLines(lines(c.a), lines(c.b))
		ga, gb := apply(ops)
		if strings.Join(ga, "|") != strings.Join(lines(c.a), "|") || strings.Join(gb, "|") != strings.Join(lines(c.b), "|") {
			t.Errorf("%q→%q: script does not reproduce inputs: %v", c.a, c.b, ops)
		}
		n := 0
		for _, o := range ops {
			if o.Kind != ' ' {
				n++
			}
		}
		if n != c.edits {
			t.Errorf("%q→%q: %d edits, want %d: %v", c.a, c.b, n, c.edits, ops)
		}
	}
}

// Random inputs over a tiny alphabet: the script must always reproduce both sides.
func TestDiffLinesRandom(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	gen := func() []string {
		n := r.Intn(30)
		s := make([]string, n)
		for i := range s {
			s[i] = string(rune('a' + r.Intn(4)))
		}
		return s
	}
	for i := 0; i < 500; i++ {
		a, b := gen(), gen()
		ga, gb := apply(diffLines(a, b))
		if fmt.Sprint(ga) != fmt.Sprint(a) || fmt.Sprint(gb) != fmt.Sprint(b) {
			t.Fatalf("case %d: %v→%v gave %v / %v", i, a, b, ga, gb)
		}
	}
}

func TestUnified(t *testing.T) {
	a := "1\n2\n3\n4\n5\n6\n7\n8\n9\n10\n11\n12\n13\n14\n15\n"
	b := "1\n2\n3\nfour\n5\n6\n7\n8\n9\n10\n11\n12\n13\n15\n16\n"
	got := Unified("route (run 1)", "route (run 2)", lines(a), lines(b), 3)
	want := `--- route (run 1)
+++ route (run 2)
@@ -1,7 +1,7 @@
 1
 2
 3
-4
+four
 5
 6
 7
@@ -11,5 +11,5 @@
 11
 12
 13
-14
 15
+16
`
	if got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
	if u := Unified("a", "b", lines(a), lines(a), 3); u != "" {
		t.Errorf("equal inputs: %q", u)
	}
	got = Unified("a", "b", nil, lines("x\ny\n"), 3)
	want = "--- a\n+++ b\n@@ -0,0 +1,2 @@\n+x\n+y\n"
	if got != want {
		t.Errorf("from empty:\n%s\nwant:\n%s", got, want)
	}
	// hunks closer than 2×context merge
	got = Unified("a", "b", lines("1\n2\n3\n4\n5\n6\n7\n"), lines("x\n2\n3\n4\n5\n6\ny\n"), 3)
	if strings.Count(got, "@@ ") != 1 || !strings.Contains(got, "@@ -1,7 +1,7 @@") {
		t.Errorf("merge:\n%s", got)
	}
}

// Past maxEdits the script is a wholesale replacement, but still correct.
func TestDiffLinesCap(t *testing.T) {
	defer func(n int) { maxEdits = n }(maxEdits)
	maxEdits = 2
	a, b := lines("k\na\nb\nc\nd\nk\n"), lines("k\nw\nx\ny\nz\nk\n")
	ops := diffLines(a, b)
	ga, gb := apply(ops)
	if fmt.Sprint(ga) != fmt.Sprint(a) || fmt.Sprint(gb) != fmt.Sprint(b) {
		t.Fatalf("capped script wrong: %v", ops)
	}
	if u := Unified("a", "b", a, b, 1); !strings.Contains(u, "@@ -1,6 +1,6 @@\n k\n-a\n-b\n-c\n-d\n+w\n+x\n+y\n+z\n k\n") {
		t.Errorf("capped unified:\n%s", u)
	}
}

func TestSplitLines(t *testing.T) {
	for in, want := range map[string]int{"": 0, "a": 1, "a\n": 1, "a\nb": 2, "\n": 1, "a\n\n": 2} {
		if got := len(SplitLines(in)); got != want {
			t.Errorf("%q: %d lines, want %d", in, got, want)
		}
	}
}
