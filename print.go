package main

// The printer: header, rows (tty / plain / json) and the verdict footer
// (docs/specs/cli.md § Output).

import (
	"encoding/json"
	"fmt"
	"io"
	"runtime"
	"strings"
	"time"
)

type printer struct {
	o *Opts
	w io.Writer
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
	fmt.Fprintf(p.w, "%s %s · %s/%s · %s · %s\n", p.c("1", "netcheck"), version,
		runtime.GOOS, runtime.GOARCH, time.Now().Format("2006-01-02 15:04:05"), p.o.Profile)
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
	}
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

var secColor = map[string]string{"net": "34", "reach": "36", "dns": "35"}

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
	sec := p.c(secColor[x.Section], fmt.Sprintf("%-5s", strings.ToUpper(x.Section)))
	det := x.Detail
	if x.Status == Fail {
		det = p.c("31", det)
	} else if x.Status == Info || x.Status == Skip {
		det = p.c("2", det)
	}
	fmt.Fprintf(p.w, "%s %s %-24s %8s  %s\n", p.mark(x.Status), sec, trunc(x.Name, 24), ms, det)
}

func (p *printer) summary(v Verdict, n int, dur time.Duration, ni *NetInfo, logPath string) {
	if p.o.JSON {
		_ = json.NewEncoder(p.w).Encode(map[string]any{
			"type": "summary", "exit": v.exit, "notes": v.notes, "facts": v.facts,
			"checks": n, "ms": ms(dur), "netid": netID(ni), "log": logPath,
		})
		return
	}
	fmt.Fprintln(p.w, p.c("2", "── verdict "+strings.Repeat("─", 40)))
	var chips []string
	for _, k := range factOrder {
		t, ok := v.facts[k]
		if !ok || t == na {
			continue
		}
		chips = append(chips, k+" "+p.mark([]Status{Info, OK, Warn, Fail}[t]))
	}
	if len(chips) > 0 {
		fmt.Fprintln(p.w, "  "+strings.Join(chips, "  "))
	}
	col := map[int]string{0: "32", 1: "33", 2: "31"}[v.exit]
	for _, s := range v.notes {
		fmt.Fprintln(p.w, "  "+p.c(col, "→ "+s))
	}
	tail := fmt.Sprintf("  %s · %d checks · net %s", dur.Round(time.Millisecond), n, netID(ni))
	if logPath != "" {
		tail += " · logged"
	}
	fmt.Fprintln(p.w, p.c("2", tail))
}
