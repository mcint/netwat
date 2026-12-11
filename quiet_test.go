package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
)

// quiet hides hints as a personal default; an explicit hints setting at the
// same or a higher layer still wins (docs/specs/cli.md § Output, Quiet).
func TestEffectiveHints(t *testing.T) {
	cases := []struct {
		env   map[string]string
		flags map[string]string
		want  bool
	}{
		{nil, nil, true}, // built-in: hints on
		{map[string]string{"NETCHECK_QUIET": "1"}, nil, false},                              // 12-factor quiet
		{nil, map[string]string{"quiet": "on"}, false},                                      // -q
		{map[string]string{"NETCHECK_QUIET": "1"}, map[string]string{"hints": "on"}, true},  // --hints beats env quiet
		{nil, map[string]string{"quiet": "on", "hints": "on"}, true},                        // -q --hints: explicit hints wins a tie
		{map[string]string{"NETCHECK_HINTS": "1"}, map[string]string{"quiet": "on"}, false}, // flag quiet beats env hints
		{map[string]string{"NETCHECK_QUIET": "1"}, map[string]string{"quiet": "off"}, true}, // --no-quiet
	}
	for i, c := range cases {
		s, err := loadSettings(filepath.Join(t.TempDir(), "none.json"), func(k string) string { return c.env[k] })
		if err != nil {
			t.Fatal(err)
		}
		for k, v := range c.flags {
			s.SetFlag(k, v)
		}
		if got := effectiveHints(s); got != c.want {
			t.Errorf("case %d env=%v flags=%v: hints=%v, want %v", i, c.env, c.flags, got, c.want)
		}
	}
}

// On a terminal a row never wraps: the hint goes first, then the detail clips.
func TestRowClipsToWidth(t *testing.T) {
	var b bytes.Buffer
	p := &printer{o: &Opts{Color: true}, w: &b, width: 60, hints: true, clip: true}
	p.row(Result{Section: "dns", Kind: "lookup", Name: "quad9 9.9.9.9", Status: OK, MS: 12.3,
		Detail: "example.com → " + strings.Repeat("2606:4700::6810:84e5 ", 6), Cmd: "dig @9.9.9.9 example.com"})
	line := strings.TrimRight(b.String(), "\n")
	if visibleLen(line) > 60 {
		t.Errorf("row is %d columns on a 60-column terminal:\n%s", visibleLen(line), line)
	}
	if !strings.Contains(line, "…") || strings.Contains(line, "# dig") {
		t.Errorf("want a clipped detail and no hint:\n%s", line)
	}
}

// Piped/plain output is never clipped: it is for grep and diff.
func TestPlainRowNotClipped(t *testing.T) {
	var b bytes.Buffer
	p := &printer{o: &Opts{}, w: &b, width: 60}
	long := strings.Repeat("x", 200)
	p.row(Result{Section: "dns", Name: "n", Status: OK, Detail: long})
	if !strings.Contains(b.String(), long) {
		t.Errorf("plain output clipped")
	}
}

func TestHeaderClipsToWidth(t *testing.T) {
	var b bytes.Buffer
	p := &printer{o: &Opts{Profile: "quick"}, w: &b, width: 40, clip: true}
	p.header()
	if l := strings.SplitN(b.String(), "\n", 2)[0]; visibleLen(l) > 40 {
		t.Errorf("header %d columns on a 40-column terminal: %q", visibleLen(l), l)
	}
}
