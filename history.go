package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
)

// ---------------------------------------------------------------- log + history

func logFile() string {
	if p := os.Getenv("NETCHECK_LOG_FILE"); p != "" {
		return p
	}
	base := os.Getenv("XDG_STATE_HOME")
	if base == "" {
		h, _ := os.UserHomeDir()
		base = filepath.Join(h, ".local", "state")
	}
	return filepath.Join(base, "netcheck", "runs.jsonl")
}

type runRec struct {
	TS      time.Time `json:"ts"`
	Version string    `json:"version"`
	OS      string    `json:"os"`
	NetID   string    `json:"netid"`
	Domain  string    `json:"dhcp_domain,omitempty"`
	DurMS   float64   `json:"dur_ms"`
	Exit    int       `json:"exit"`
	Notes   []string  `json:"notes"`
	Results []Result  `json:"results"`
}

func netID(ni *NetInfo) string {
	switch {
	case ni == nil:
		return "?"
	case ni.GWMAC != "":
		return ni.GWMAC
	case ni.GW4 != "":
		return "gw:" + ni.GW4
	}
	return "none"
}

func appendLog(ni *NetInfo, rs []Result, v Verdict, dur time.Duration) string {
	p := logFile()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return ""
	}
	f, err := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return ""
	}
	defer f.Close()
	rec := runRec{TS: time.Now(), Version: version, OS: runtime.GOOS, NetID: netID(ni),
		DurMS: ms(dur), Exit: v.exit, Notes: v.notes, Results: rs}
	if ni != nil && ni.DHCP != nil {
		rec.Domain = ni.DHCP.Domain
	}
	if json.NewEncoder(f).Encode(rec) != nil {
		return ""
	}
	return p
}

// ---------------------------------------------------------------- history

func runHistory(args []string) int {
	fs := flag.NewFlagSet("history", flag.ContinueOnError)
	n := fs.Int("n", 15, "recent runs to show")
	byNet := fs.Bool("by-net", false, "aggregate per network (gateway MAC)")
	if err := fs.Parse(args); err != nil {
		return 3
	}
	f, err := os.Open(logFile())
	if err != nil {
		fmt.Fprintf(os.Stderr, "netcheck: no history yet (%s) — run with -log or NETCHECK_LOG=1\n", logFile())
		return 1
	}
	defer f.Close()
	var recs []runRec
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<24)
	for sc.Scan() {
		var rr runRec
		if json.Unmarshal(sc.Bytes(), &rr) == nil {
			recs = append(recs, rr)
		}
	}
	if *byNet {
		type agg struct {
			runs, bad int
			last      time.Time
			dns       map[string][]float64
			dom       string
		}
		m := map[string]*agg{}
		for _, rr := range recs {
			a := m[rr.NetID]
			if a == nil {
				a = &agg{dns: map[string][]float64{}}
				m[rr.NetID] = a
			}
			a.runs++
			if rr.Exit >= 2 {
				a.bad++
			}
			a.last, a.dom = rr.TS, rr.Domain
			for c, v := range dnsMS(rr.Results) {
				a.dns[c] = append(a.dns[c], v)
			}
		}
		fmt.Printf("%-20s %-10s %5s %6s  %-16s %s\n", "net", "domain", "runs", "broken", "last", "median dns ms")
		for id, a := range m {
			fmt.Printf("%-20s %-10s %5d %5.0f%%  %-16s %s\n", trunc(id, 20), trunc(orDash(a.dom), 10), a.runs,
				100*float64(a.bad)/float64(a.runs), a.last.Format("2006-01-02 15:04"), medians(a.dns))
		}
		return 0
	}
	if len(recs) > *n {
		recs = recs[len(recs)-*n:]
	}
	for _, rr := range recs {
		note := ""
		if len(rr.Notes) > 0 {
			note = rr.Notes[0]
		}
		dm := map[string][]float64{}
		for c, v := range dnsMS(rr.Results) {
			dm[c] = []float64{v}
		}
		fmt.Printf("%s  %-18s exit %d  %-40s %s\n", rr.TS.Format("01-02 15:04"), trunc(rr.NetID, 18),
			rr.Exit, trunc(note, 40), medians(dm))
	}
	return 0
}

// dnsMS: fastest successful lookup per class in one run.
func dnsMS(rs []Result) map[string]float64 {
	out := map[string]float64{}
	for _, x := range rs {
		if x.Section == "dns" && x.Kind == "lookup" && x.Status != Fail && x.MS > 0 {
			if v, ok := out[x.Class]; !ok || x.MS < v {
				out[x.Class] = x.MS
			}
		}
	}
	return out
}

func medians(m map[string][]float64) string {
	var parts []string
	for _, c := range []string{"system", "lan", "stub", "tailnet", "public"} {
		vs := m[c]
		if len(vs) == 0 {
			continue
		}
		sort.Float64s(vs)
		parts = append(parts, fmt.Sprintf("%s %.0f", c, vs[len(vs)/2]))
	}
	return strings.Join(parts, "  ")
}
