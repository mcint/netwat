package termsafe

import "testing"

func TestLine(t *testing.T) {
	for in, want := range map[string]string{
		"\x1b]0;pwned\x07": `\x1b]0;pwned\x07`,
		"\x1b[2J":          `\x1b[2J`,
		"\u009b31m":        `\u009b31m`,
		"a\tb\x7fc\r\n":    "a\tb\\x7fc\\x0d\\x0a",
		"ok … ✓ é":         "ok … ✓ é",
	} {
		if got := Line(in); got != want {
			t.Errorf("Line(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestLines(t *testing.T) {
	if got := Lines("a\x1b\nb\r\n"); got != "a\\x1b\nb\\x0d\n" {
		t.Errorf("%q", got)
	}
}
