package main

// One table of selection examples: the golden test (examples_test.go,
// testdata/examples.golden) proves each parses as described, and
// `netcheck help select` prints them, shell-safe forms first
// (docs/specs/cli.md § Examples).

import (
	"fmt"
	"io"
	"strings"
)

type example struct {
	Token string // as typed (without shell quotes)
	Says  string // what it means, in plain words
	Err   bool   // demonstrates a usage error
}

var selectionExamples = []example{
	// phases
	{Token: "dns", Says: "one phase (needs like net run silently)"},
	{Token: "reach,dns", Says: "a list of phases, run in canonical order"},
	{Token: "..pub", Says: "everything up to and including pub"},
	{Token: "net..", Says: "net and every phase after it"},
	{Token: "dns..net", Says: "a closed range"},
	// facets narrow, left to right
	{Token: ":quad9", Says: "only Quad9 probes, in every phase that has them"},
	{Token: "dns:cf", Says: "Cloudflare lookups (pulled in even when the profile lacks them)"},
	{Token: "dns:cf:v4", Says: "Cloudflare, over IPv4 only: each : narrows"},
	{Token: "reach:v6", Says: "reachability over IPv6 only"},
	{Token: "reach:gw", Says: "just the gateway ping"},
	{Token: "reach:9.9.9.10", Says: "reach an address outside the profile"},
	{Token: "dns:192.168.1.1", Says: "query one DNS server"},
	{Token: "dns:github.com", Says: "resolve github.com in the dns phase"},
	{Token: "arp:gw", Says: "the gateway's identity rows"},
	// transports (dns only): the phase decides what a word means
	{Token: "dns:doh", Says: "DNS-over-HTTPS to each public provider (the transport, not the HTTPS record type)"},
	{Token: "dns:dot:quad9", Says: "Quad9 over DNS-over-TLS (853)"},
	{Token: "dns:tcp", Says: "DNS over TCP/53: in dns, tcp is a transport"},
	{Token: "reach:tcp", Says: "the TCP:443 reach probe: in reach, tcp is a kind"},
	{Token: ":tcp", Says: "both of the above: each phase reads tcp its own way"},
	// escalation
	{Token: "dns+", Says: "dns; if any row fails, also run the phases before it"},
	{Token: "dns:192.0.2.1+", Says: "escalate when that server fails"},
	// need quoting: ( ) [ ] are shell syntax in bash and zsh
	{Token: "dns:(cf,quad9):v4", Says: "alternatives within one dimension go in ( )"},
	{Token: "reach:(v4,v6)", Says: "both families, explicitly"},
	{Token: "dns:(udp,doh):quad9", Says: "compare plain DNS with DoH to the same provider"},
	{Token: "dns(A,AAAA,HTTPS):quad9", Says: "record types are dns parameters (HTTPS is the record type, not DoH)"},
	{Token: "dns:[2620:fe::fe]:v6", Says: "bracket an IPv6 address to separate it from following words"},
	// errors, shown so their messages are familiar
	{Token: "dns:cf:quad9", Says: "two providers in one part is ambiguous", Err: true},
	{Token: "net..dns", Says: "ranges run forwards", Err: true},
	{Token: "dns:bogus", Says: "unknown words list the known ones", Err: true},
	{Token: "reach(A)", Says: "only dns takes parameters", Err: true},
	{Token: "reach:doh", Says: "a word from another phase says where it belongs", Err: true},
}

// needsQuoting: characters bash or zsh would interpret (globs, subshells, history).
func needsQuoting(tok string) bool {
	return strings.ContainsAny(tok, "()[]{}?*!|;&<>$`'\"\\ #~")
}

func shellForm(tok string) string {
	if needsQuoting(tok) {
		return "'" + tok + "'"
	}
	return tok
}

// exampleGolden: the parser's view of one example, stable for the golden file.
func exampleGolden(ex example) string {
	sel, ok, err := parseSelection(ex.Token)
	switch {
	case err != nil:
		return fmt.Sprintf("%-26s ✗ %v", shellForm(ex.Token), err)
	case !ok:
		return fmt.Sprintf("%-26s ✗ not a selection (read as a name)", shellForm(ex.Token))
	}
	return fmt.Sprintf("%-26s → phases %s · %s", shellForm(ex.Token), strings.Join(sel.Phases, ","), sel.String())
}

// helpSelect prints the examples: shell-safe first, then quoted, then errors.
func helpSelect(w io.Writer) {
	fmt.Fprintln(w, `netcheck selection — PHASES[(params)][:facet…][+], parts joined by ','
  left scopes right: the phase decides what each later word means; each ':' narrows.
  phases: reach dns pub net wifi arp   (contract: docs/specs/cli.md § Selection)`)
	section := func(title string, pick func(example) bool) {
		fmt.Fprintln(w, "\n"+title)
		for _, ex := range selectionExamples {
			if pick(ex) {
				fmt.Fprintf(w, "  %-36s %s\n", "netcheck "+shellForm(ex.Token), ex.Says)
			}
		}
	}
	section("no quoting needed", func(ex example) bool { return !ex.Err && !needsQuoting(ex.Token) })
	section("quote these: ( ) [ ] are shell syntax in bash and zsh", func(ex example) bool { return !ex.Err && needsQuoting(ex.Token) })
	fmt.Fprintln(w, "\nusage errors (exit 3)")
	for _, ex := range selectionExamples {
		if ex.Err {
			_, _, err := parseSelection(ex.Token)
			fmt.Fprintf(w, "  %-36s %s\n  %-36s   → %v\n", "netcheck "+shellForm(ex.Token), ex.Says, "", err)
		}
	}
}
