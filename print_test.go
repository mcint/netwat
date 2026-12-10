package main

import (
	"bytes"
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"
)

// ---------------------------------------------------------------- terminal safety

func TestTermSafe(t *testing.T) {
	for in, want := range map[string]string{
		"\x1b]0;pwned\x07": `\x1b]0;pwned\x07`,
		"\x1b[2J":          `\x1b[2J`,
		"\u009b31m":        `\u009b31m`,
		"a\tb\x7fc\r\n":    "a\tb\\x7fc\\x0d\\x0a",
		"ok … ✓ é":         "ok … ✓ é",
	} {
		if got := termSafe(in); got != want {
			t.Errorf("termSafe(%q) = %q, want %q", in, got, want)
		}
	}
}

var sgr = regexp.MustCompile("\x1b\\[[0-9;]*m")

// Hostile text from the network never reaches the terminal as control codes.
func TestRowsAndRawAreSanitised(t *testing.T) {
	for _, h := range []string{"\x1b]0;pwned\x07", "\x1b[2J", "\u009b31m"} {
		rl := &rawLog{}
		rl.add(RawCmd{Cmd: "dns-sd " + h, Out: "line " + h + "\n", Err: h})
		o := &Opts{Color: true, Hints: true, V: 3, Raw: rl}
		for _, explain := range []bool{false, true} {
			o.Explain = explain
			p, b := testPrinter(o, 200, true)
			p.row(Result{Section: "dns", Name: "n" + h, Detail: "d" + h, Cmd: "c" + h, Status: Fail})
			p.summary(Verdict{notes: []string{"all good"}, facts: map[string]tri{}}, 0, 0, nil, "")
			// only our own SGR codes may remain: strip them, then no control may be left
			for _, r := range sgr.ReplaceAllString(b.String(), "") {
				if (r < 0x20 && r != '\n' && r != '\t') || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
					t.Errorf("explain=%v: control %U leaked for %q:\n%q", explain, r, h, b.String())
					break
				}
			}
		}
	}
}

// ---------------------------------------------------------------- printer rows

func testPrinter(o *Opts, width int, hints bool) (*printer, *bytes.Buffer) {
	var b bytes.Buffer
	return &printer{o: o, w: &b, width: width, hints: hints}, &b
}

var hinted = Result{Section: "dns", Kind: "lookup", Class: "public", Name: "quad9", Status: OK, MS: 12.3,
	Detail: "93.184.215.14", Cmd: "dig @9.9.9.9 example.com"}

func TestHintRightAligned(t *testing.T) {
	p, b := testPrinter(&Opts{Hints: true}, 100, true)
	p.row(hinted)
	line := strings.TrimSuffix(b.String(), "\n")
	if strings.Count(b.String(), "\n") != 1 {
		t.Fatalf("want one line, got %q", b.String())
	}
	if !strings.HasSuffix(line, "# dig @9.9.9.9 example.com") {
		t.Errorf("no hint at the end: %q", line)
	}
	if n := utf8.RuneCountInString(line); n != 100 {
		t.Errorf("hint not at the right edge: width %d, want 100: %q", n, line)
	}
}

func TestHintDroppedWhenItWouldWrap(t *testing.T) {
	p, b := testPrinter(&Opts{Hints: true}, 60, true)
	p.row(hinted)
	if strings.Contains(b.String(), "#") {
		t.Errorf("hint should be dropped at width 60: %q", b.String())
	}
}

func TestHintOffInPlainOrNoHints(t *testing.T) {
	// plain (no colour): the constructor turns hints off
	if p := newPrinter(&Opts{Hints: true}, &bytes.Buffer{}); p.hints {
		t.Error("plain mode must not carry hints")
	}
	if p := newPrinter(&Opts{Hints: false, Color: true}, &bytes.Buffer{}); p.hints {
		t.Error("--no-hints must not carry hints")
	}
	if p := newPrinter(&Opts{Hints: true, Color: true}, &bytes.Buffer{}); !p.hints {
		t.Error("tty with hints on should carry hints")
	}
	p, b := testPrinter(&Opts{}, 100, false)
	p.row(hinted)
	if strings.Contains(b.String(), "#") || strings.Contains(b.String(), "$") {
		t.Errorf("no hint expected: %q", b.String())
	}
}

func TestExplainLine(t *testing.T) {
	for _, hints := range []bool{false, true} {
		p, b := testPrinter(&Opts{Explain: true, Hints: hints}, 100, hints)
		p.row(hinted)
		lines := strings.Split(strings.TrimSuffix(b.String(), "\n"), "\n")
		if len(lines) != 2 {
			t.Fatalf("hints=%v: want row + explain line, got %q", hints, b.String())
		}
		if strings.Contains(lines[0], "#") {
			t.Errorf("hints=%v: explain replaces the inline hint: %q", hints, lines[0])
		}
		if lines[1] != "    $ dig @9.9.9.9 example.com" {
			t.Errorf("hints=%v: explain line %q", hints, lines[1])
		}
	}
	// no Cmd: no explain line
	p, b := testPrinter(&Opts{Explain: true}, 100, false)
	x := hinted
	x.Cmd = ""
	p.row(x)
	if strings.Count(b.String(), "\n") != 1 {
		t.Errorf("explain without cmd: %q", b.String())
	}
}

func TestExplainLineDim(t *testing.T) {
	p, b := testPrinter(&Opts{Explain: true, Color: true}, 100, true)
	p.row(hinted)
	if !strings.Contains(b.String(), "\n\x1b[2m    $ dig @9.9.9.9 example.com\x1b[0m\n") {
		t.Errorf("explain line not dim: %q", b.String())
	}
}

func TestHintDimAndAlignedWithColour(t *testing.T) {
	p, b := testPrinter(&Opts{Hints: true, Color: true}, 100, true)
	p.row(hinted)
	line := strings.TrimSuffix(b.String(), "\n")
	if !strings.HasSuffix(line, "\x1b[2m# dig @9.9.9.9 example.com\x1b[0m") {
		t.Errorf("hint not dim: %q", line)
	}
	if n := visibleLen(line); n != 100 {
		t.Errorf("visible width %d, want 100: %q", n, line)
	}
}

func TestJSONKeepsCmd(t *testing.T) {
	p, b := testPrinter(&Opts{JSON: true, Explain: true}, 100, true)
	p.row(hinted)
	s := b.String()
	if !strings.Contains(s, `"cmd":"dig @9.9.9.9 example.com"`) || strings.Count(s, "\n") != 1 {
		t.Errorf("json row: %q", s)
	}
}

func TestFocus(t *testing.T) {
	o := &Opts{Color: true, Focus: map[string]bool{"dns": true}}
	p, b := testPrinter(o, 100, false)
	p.row(hinted)
	p.row(Result{Section: "reach", Kind: "tcp", Name: "quad9", Status: OK})
	lines := strings.Split(strings.TrimSuffix(b.String(), "\n"), "\n")
	if !strings.Contains(lines[0], "\x1b[1;35mDNS  \x1b[0m") {
		t.Errorf("focused section label not bold: %q", lines[0])
	}
	if !strings.Contains(lines[0], "\x1b[1mquad9") {
		t.Errorf("focused name not bold: %q", lines[0])
	}
	if strings.Contains(lines[1], "\x1b[1") {
		t.Errorf("unfocused row has bold: %q", lines[1])
	}
	// plain: focus changes nothing
	po := &Opts{Focus: map[string]bool{"dns": true}}
	p1, b1 := testPrinter(po, 100, false)
	p2, b2 := testPrinter(&Opts{}, 100, false)
	p1.row(hinted)
	p2.row(hinted)
	if b1.String() != b2.String() {
		t.Errorf("focus changed plain output:\n%q\n%q", b1.String(), b2.String())
	}
}

func TestTermWidth(t *testing.T) {
	t.Setenv("COLUMNS", "123")
	if w := termWidth(); w != 123 {
		t.Errorf("COLUMNS: got %d", w)
	}
	t.Setenv("COLUMNS", "junk")
	if w := termWidth(); w <= 0 {
		t.Errorf("fallback width %d", w)
	}
}

// ---------------------------------------------------------------- -vvv raw

func TestRawBeforeVerdict(t *testing.T) {
	rl := &rawLog{}
	rl.add(RawCmd{Cmd: "route -n get default", Out: "gateway: 192.168.1.1\ninterface: en0\n", MS: 3})
	rl.add(RawCmd{Cmd: "arp -an", Out: "", MS: 1.5, Err: "exit status 1"})
	o := &Opts{V: 3, Raw: rl}
	p, b := testPrinter(o, 100, false)
	p.summary(Verdict{notes: []string{"all good"}, facts: map[string]tri{}}, 0, 0, nil, "")
	s := b.String()
	want := "$ arp -an  (1.5ms) exit status 1\n" +
		"$ route -n get default  (3.0ms)\n    gateway: 192.168.1.1\n    interface: en0\n" +
		"── verdict"
	if !strings.HasPrefix(s, want) {
		t.Errorf("raw block:\n%s\nwant prefix:\n%s", s, want)
	}
	for _, v := range []int{0, 2} {
		o.V = v
		p, b := testPrinter(o, 100, false)
		p.summary(Verdict{notes: []string{"all good"}, facts: map[string]tri{}}, 0, 0, nil, "")
		if strings.Contains(b.String(), "$ ") {
			t.Errorf("V=%d prints raw: %q", v, b.String())
		}
	}
}

func TestVisibleLen(t *testing.T) {
	for s, n := range map[string]int{"abc": 3, "\x1b[1;35mDNS\x1b[0m": 3, "✓ x…": 4, "": 0} {
		if got := visibleLen(s); got != n {
			t.Errorf("visibleLen(%q) = %d, want %d", s, got, n)
		}
	}
}
