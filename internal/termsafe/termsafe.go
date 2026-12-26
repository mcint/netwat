// Package termsafe makes text that came from the network safe to print.
package termsafe

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// Line renders network-derived text inert before it reaches a terminal:
// C0 controls other than tab, DEL and C1 controls (U+0080–U+009F, incl. the
// one-byte CSI U+009B) become visible escapes, so a hostile PTR name, SSID or
// command output can't move the cursor, retitle the window or clear the screen.
// Invalid UTF-8 becomes U+FFFD. Apply it before adding our own colour codes.
func Line(s string) string {
	clean := true
	for _, r := range s {
		if r == utf8.RuneError || (r < 0x20 && r != '\t') || (r >= 0x7f && r <= 0x9f) {
			clean = false
			break
		}
	}
	if clean {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		switch {
		case (r < 0x20 && r != '\t') || r == 0x7f:
			fmt.Fprintf(&b, `\x%02x`, r)
		case r >= 0x80 && r <= 0x9f:
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			b.WriteRune(r) // includes U+FFFD for invalid bytes
		}
	}
	return b.String()
}

// Lines is Line for text of several lines: it keeps the line breaks.
func Lines(s string) string {
	ls := strings.Split(s, "\n")
	for i := range ls {
		ls[i] = Line(ls[i])
	}
	return strings.Join(ls, "\n")
}
