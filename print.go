package main

// The printer: header, rows (tty / plain / json) and the verdict footer
// (docs/specs/cli.md § Output).

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

type printer struct {
	o          *Opts
	w          io.Writer
	width      int      // terminal columns, for right-aligned hints
	place      string   // known place, "~" when inferred; footer and JSON summary
	placeNotes []string // what --place=NAME did, or why it refused
	clip       bool     // on a terminal: rows never wrap (hint dropped first, then detail clipped)
	hints      bool     // inline `# cmd` hints: tty (colour on), hints on, not JSON
}

func newPrinter(o *Opts, w io.Writer) *printer {
	return &printer{o: o, w: w, width: termWidth(), hints: o.Hints && o.Color && !o.JSON, clip: o.Color && !o.JSON}
}

// termWidth: $COLUMNS, else the terminal's own size, else 100.
func termWidth() int {
	if n, err := strconv.Atoi(os.Getenv("COLUMNS")); err == nil && n > 0 {
		return n
	}
	if n := ttyWidth(os.Stdout.Fd()); n > 0 {
		return n
	}
	return 100
}

// termSafe renders network-derived text inert before it reaches a terminal:
// C0 controls other than tab, DEL and C1 controls (U+0080–U+009F, incl. the
// one-byte CSI U+009B) become visible escapes, so a hostile PTR name, SSID or
// command output can't move the cursor, retitle the window or clear the screen.
// Invalid UTF-8 becomes U+FFFD. Apply it before adding our own colour codes.
func termSafe(s string) string {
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

// visibleLen counts the columns a string takes, skipping ANSI SGR sequences.
func visibleLen(s string) int {
	n, esc := 0, false
	for _, r := range s {
		switch {
		case esc:
			esc = r != 'm'
		case r == '\x1b':
			esc = true
		default:
			n++
		}
	}
	return n
}

func (p *printer) c(code, s string) string {
	if !p.o.Color {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

func (p *printer) header() {
	if p.o.JSON {
		return
	}
	rest := fmt.Sprintf(" %s · %s/%s · %s · %s", version,
		runtime.GOOS, runtime.GOARCH, time.Now().Format("2006-01-02 15:04:05"), p.o.Profile)
	if p.clip && p.width > len("netcheck")+1 && len([]rune(rest))+len("netcheck") > p.width {
		rest = string([]rune(rest)[:p.width-len("netcheck")-1]) + "…"
	}
	fmt.Fprintln(p.w, p.c("1", "netcheck")+rest)
	if p.o.V >= 2 {
		var implicit []string
		for _, ph := range phaseOrder {
			if p.o.Run[ph] && !p.o.Sections[ph] {
				implicit = append(implicit, ph)
			}
		}
		line := "phases " + strings.Join(p.o.Phases, ",")
		if len(implicit) > 0 {
			line += " (+" + strings.Join(implicit, ",") + " implicit)"
		}
		fmt.Fprintln(p.w, p.c("2", line+" · "+strings.Join(p.o.Settings.Sources(), " ")))
		if p.o.Sel != nil {
			fmt.Fprintln(p.w, p.c("2", "selection "+p.o.Sel.String()))
		}
	}
}

// escalated introduces the second pass: a dim header, or a JSONL record.
func (p *printer) escalated(failed, more []string) {
	if p.o.JSON {
		_ = json.NewEncoder(p.w).Encode(map[string]any{"type": "escalate", "failed": failed, "phases": more})
		return
	}
	fmt.Fprintln(p.w, p.c("2", "── escalated: "+strings.Join(failed, ",")+" failed → "+strings.Join(more, ",")))
}

func (p *printer) mark(s Status) string {
	switch s {
	case OK:
		return p.c("32", "✓")
	case Warn:
		return p.c("33", "!")
	case Fail:
		return p.c("31", "✗")
	case Skip:
		return p.c("2", "-")
	}
	return p.c("2", "·")
}

var secColor = map[string]string{"reach": "36", "dns": "35", "pub": "32", "net": "34", "wifi": "33", "arp": "94"}

func (p *printer) row(x Result) {
	if p.o.JSON {
		_ = json.NewEncoder(p.w).Encode(struct {
			Type string `json:"type"`
			*Result
		}{"result", &x})
		return
	}
	ms := ""
	if x.MS > 0 {
		ms = fmt.Sprintf("%.1fms", x.MS)
	}
	secCode := secColor[x.Section]
	name := fmt.Sprintf("%-24s", trunc(termSafe(x.Name), 24))
	if p.o.Focus[x.Section] { // --focus: bright label, bold name; nothing else changes
		secCode = "1;" + secCode
		name = p.c("1", name)
	}
	sec := p.c(secCode, fmt.Sprintf("%-5s", strings.ToUpper(x.Section)))
	det := termSafe(x.Detail)
	if p.clip && p.width > 0 { // never wrap: clip the detail to what is left of the line
		head := visibleLen(fmt.Sprintf("%s %-5s %s %8s  ", "x", "", name, ms))
		if room := p.width - head; room > 1 && len([]rune(det)) > room {
			det = string([]rune(det)[:room-1]) + "…"
		}
	}
	if x.Status == Fail {
		det = p.c("31", det)
	} else if x.Status == Info || x.Status == Skip {
		det = p.c("2", det)
	}
	line := fmt.Sprintf("%s %s %s %8s  %s", p.mark(x.Status), sec, name, ms, det)
	switch {
	case x.Cmd == "":
	case p.o.Explain: // the hint on its own line, in any non-JSON mode
		line += "\n" + p.c("2", "    $ "+termSafe(x.Cmd))
	case p.hints: // right-aligned at the terminal edge, dropped if it would wrap
		hint := "# " + termSafe(x.Cmd)
		if pad := p.width - visibleLen(line) - visibleLen(hint); pad >= 2 {
			line += strings.Repeat(" ", pad) + p.c("2", hint)
		}
	}
	fmt.Fprintln(p.w, line)
}

// raw prints each captured external command with its output, indented and dim (-vvv).
func (p *printer) raw(cmds []RawCmd) {
	for _, c := range cmds {
		head := fmt.Sprintf("$ %s  (%.1fms)", termSafe(c.Cmd), c.MS)
		if c.Err != "" {
			head += " " + termSafe(c.Err)
		}
		fmt.Fprintln(p.w, head)
		for _, l := range strings.Split(strings.TrimRight(c.Out, "\n"), "\n") {
			if l != "" {
				fmt.Fprintln(p.w, p.c("2", "    "+termSafe(l)))
			}
		}
	}
}

func (p *printer) summary(v Verdict, n int, dur time.Duration, ni *NetInfo, logPath string) {
	if p.o.JSON {
		_ = json.NewEncoder(p.w).Encode(map[string]any{
			"type": "summary", "exit": v.exit, "notes": v.notes, "facts": v.facts,
			"checks": n, "ms": ms(dur), "netid": netID(ni), "log": logPath, "place": p.place,
		})
		for _, n := range p.placeNotes { // stdout stays JSON
			fmt.Fprintln(os.Stderr, "netcheck: place:", termSafeLines(n))
		}
		return
	}
	if p.o.V >= 3 && p.o.Raw != nil {
		p.raw(p.o.Raw.All())
	}
	fmt.Fprintln(p.w, p.c("2", "── verdict "+strings.Repeat("─", 40)))
	var chips []string
	for _, k := range factOrder {
		t, ok := v.facts[k]
		if !ok || t == na {
			continue
		}
		chips = append(chips, k+" "+p.mark([]Status{Info, OK, Warn, Fail, Skip}[t]))
	}
	if len(chips) > 0 {
		fmt.Fprintln(p.w, "  "+strings.Join(chips, "  "))
	}
	col := map[int]string{0: "32", 1: "33", 2: "31"}[v.exit]
	for _, s := range v.notes {
		fmt.Fprintln(p.w, "  "+p.c(col, "→ "+s))
	}
	tail := fmt.Sprintf("  %s · %d checks · net %s", dur.Round(time.Millisecond), n, termSafe(netID(ni)))
	if p.place != "" {
		tail += " · place " + p.place
	}
	if logPath != "" {
		tail += " · logged"
	}
	fmt.Fprintln(p.w, p.c("2", tail))
	for _, n := range p.placeNotes {
		fmt.Fprintln(p.w, "  place: "+termSafeLines(n))
	}
}
