// netcheck — fast, never-wait network triage: reach → dns → local config.
// Everything runs concurrently; rows stream as they finish; a verdict closes.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

const version = "0.5.0"

type Status string

const (
	OK   Status = "ok"
	Warn Status = "warn"
	Fail Status = "fail"
	Info Status = "info"
	Skip Status = "skip"
)

// Result is one streamed row. Section: net | reach | dns.
type Result struct {
	Section string  `json:"section"`
	Kind    string  `json:"kind"`            // iface route dhcp dnscfg | tcp icmp captive | lookup canary
	Class   string  `json:"class,omitempty"` // internet gateway | system public lan tailnet stub os custom
	Fam     string  `json:"fam,omitempty"`   // 4 | 6
	Name    string  `json:"name"`
	Target  string  `json:"target,omitempty"`
	Status  Status  `json:"status"`
	MS      float64 `json:"ms,omitempty"`
	Detail  string  `json:"detail,omitempty"`
}

type Opts struct {
	Timeout  time.Duration
	JSON     bool
	Verbose  bool
	No6      bool
	TCP      bool
	Log      bool
	Color    bool
	Names    []string
	Servers  []string
	Sections map[string]bool
}

type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ",") }
func (l *listFlag) Set(v string) error { *l = append(*l, strings.Split(v, ",")...); return nil }

func main() { os.Exit(cli(os.Args[1:])) }

func cli(args []string) int {
	cmd := "check"
	if len(args) > 0 {
		switch args[0] {
		case "-V", "--version":
			args[0] = "version"
		case "-h", "--help":
			args[0] = "help"
		}
		if !strings.HasPrefix(args[0], "-") {
			cmd, args = args[0], args[1:]
		}
	}
	switch cmd {
	case "check", "reach", "dns", "info":
		return runCheck(cmd, args)
	case "history":
		return runHistory(args)
	case "version":
		fmt.Printf("netcheck %s %s/%s\n", version, runtime.GOOS, runtime.GOARCH)
		return 0
	case "help":
		usage(os.Stdout)
		return 0
	}
	return runExternal(cmd, args)
}

func usage(w io.Writer) {
	fmt.Fprint(w, `netcheck — never-wait network triage

usage: netcheck [command] [flags] [name...]

commands
  check      (default) reach + dns + local net info, then a verdict
  reach      internet + gateway reachability (tcp:443, icmp, captive portal)
  dns        system resolver vs public / DHCP-LAN / tailnet / stub servers
  info       own IPs and ranges, gateway (+MAC), DHCP offer, resolver config
  history    summarize logged runs (-n N, -by-net)
  version
  <other>    runs netcheck-<other> from ~/.config/netcheck/libexec or PATH

flags
  -t, -timeout D   per-probe timeout (default 2s); nothing waits longer
  -name N          name(s) to resolve, repeatable or comma list (default example.com)
  -server IP       extra DNS server(s) to query directly
  -tcp             also query public servers over TCP/53
  -4               skip IPv6 probes
  -v               verbose: link-local addrs, scoped/mdns resolvers, all DHCP options
  -json            stream JSON lines (results, then a summary record)
  -log             append the run to the history log (or NETCHECK_LOG=1)
  -no-color

exit: 0 ok · 1 warnings · 2 broken · 3 usage
`)
}

func runCheck(cmd string, args []string) int {
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.Usage = func() { usage(os.Stderr) }
	o := &Opts{}
	fs.DurationVar(&o.Timeout, "t", 2*time.Second, "")
	fs.DurationVar(&o.Timeout, "timeout", 2*time.Second, "")
	fs.BoolVar(&o.JSON, "json", false, "")
	fs.BoolVar(&o.Verbose, "v", false, "")
	fs.BoolVar(&o.No6, "4", false, "")
	fs.BoolVar(&o.TCP, "tcp", false, "")
	fs.BoolVar(&o.Log, "log", os.Getenv("NETCHECK_LOG") != "", "")
	noColor := fs.Bool("no-color", false, "")
	var names, servers listFlag
	fs.Var(&names, "name", "")
	fs.Var(&servers, "server", "")

	// allow flags and positional names in any order
	for {
		if err := fs.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 3
		}
		rest := fs.Args()
		if len(rest) == 0 {
			break
		}
		names = append(names, rest[0])
		args = rest[1:]
	}
	if len(names) == 0 {
		names = listFlag{"example.com"}
	}
	o.Names, o.Servers = names, servers
	o.Color = !*noColor && os.Getenv("NO_COLOR") == "" && !o.JSON && isTTY(os.Stdout)
	switch cmd {
	case "check":
		o.Sections = map[string]bool{"net": true, "reach": true, "dns": true}
	case "info":
		o.Sections = map[string]bool{"net": true}
	default:
		o.Sections = map[string]bool{cmd: true}
	}
	return check(o)
}

// ---------------------------------------------------------------- runner

type Runner struct {
	o   *Opts
	out chan Result
	wg  sync.WaitGroup
}

func (r *Runner) spawn(f func()) {
	r.wg.Add(1)
	go func() { defer r.wg.Done(); f() }()
}
func (r *Runner) emit(x Result) { r.out <- x }

func check(o *Opts) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 2*o.Timeout+2*time.Second)
	defer cancel()

	start := time.Now()
	r := &Runner{o: o, out: make(chan Result, 64)}
	pr := &printer{o: o, w: os.Stdout}
	pr.header()

	var results []Result
	done := make(chan struct{})
	go func() {
		for x := range r.out {
			if !o.Sections[x.Section] {
				continue
			}
			pr.row(x)
			results = append(results, x)
		}
		close(done)
	}()

	var ni *NetInfo
	r.spawn(func() {
		ni = gatherNet(ctx, o.Verbose) // ~tens of ms; gates gateway + DHCP-DNS probes
		r.emitNet(ni)
		r.dependent(ctx, ni)
	})
	if o.Sections["reach"] {
		r.reach(ctx)
	}
	if o.Sections["dns"] {
		r.dnsBase(ctx)
	}
	r.wg.Wait()
	close(r.out)
	<-done

	interrupted := errors.Is(context.Cause(ctx), context.Canceled)
	v := verdict(results, o)
	if interrupted {
		v.notes = append([]string{"interrupted — partial results"}, v.notes...)
	}
	dur := time.Since(start)
	logPath := ""
	if o.Log {
		logPath = appendLog(ni, results, v, dur)
	}
	pr.summary(v, len(results), dur, ni, logPath)
	return v.exit
}

// ---------------------------------------------------------------- output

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
	fmt.Fprintf(p.w, "%s %s · %s/%s · %s\n", p.c("1", "netcheck"), version,
		runtime.GOOS, runtime.GOARCH, time.Now().Format("2006-01-02 15:04:05"))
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

func trunc(s string, n int) string {
	if len([]rune(s)) <= n {
		return s
	}
	return string([]rune(s)[:n-1]) + "…"
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

func isTTY(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

func shortErr(ctx context.Context, err error) string {
	if ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "timeout"
	}
	e := err.Error()
	if i := strings.LastIndex(e, ": "); i >= 0 {
		e = e[i+2:]
	}
	return e
}

// ---------------------------------------------------------------- verdict

type tri int

const (
	na tri = iota
	good
	meh
	bad
)

var factOrder = []string{"v4", "v6", "gw", "portal", "dns-sys", "dns-pub", "dns-lan", "dns-ts", "nx"}

type Verdict struct {
	exit  int
	notes []string
	facts map[string]tri
}

// agg folds matching rows: best = any success wins; worst = any failure counts.
func agg(rs []Result, best bool, pred func(Result) bool) tri {
	out := na
	for _, x := range rs {
		if !pred(x) {
			continue
		}
		t := map[Status]tri{OK: good, Warn: meh, Fail: bad}[x.Status]
		if t == na {
			continue
		}
		if out == na || (best && t < out) || (!best && t > out) {
			out = t
		}
	}
	return out
}

func verdict(rs []Result, o *Opts) Verdict {
	is := func(sec, kind, class, fam string) func(Result) bool {
		return func(x Result) bool {
			return x.Section == sec && (kind == "" || x.Kind == kind) &&
				(class == "" || x.Class == class) && (fam == "" || x.Fam == fam)
		}
	}
	reachK := func(class, fam string) func(Result) bool {
		return func(x Result) bool {
			return x.Section == "reach" && (x.Kind == "tcp" || x.Kind == "icmp") && x.Class == class && (fam == "" || x.Fam == fam)
		}
	}
	f := map[string]tri{
		"v4":      agg(rs, true, reachK("internet", "4")),
		"v6":      agg(rs, true, reachK("internet", "6")),
		"gw":      agg(rs, true, reachK("gateway", "")),
		"portal":  agg(rs, true, is("reach", "captive", "", "")),
		"dns-sys": agg(rs, false, is("dns", "lookup", "system", "")),
		"dns-pub": agg(rs, true, is("dns", "lookup", "public", "")),
		"dns-lan": agg(rs, false, is("dns", "lookup", "lan", "")),
		"dns-ts":  agg(rs, false, is("dns", "lookup", "tailnet", "")),
		"nx":      agg(rs, false, is("dns", "canary", "", "")),
	}
	v := Verdict{facts: f}
	add := func(code int, s string) {
		v.notes = append(v.notes, s)
		if code > v.exit {
			v.exit = code
		}
	}
	inet := f["v4"] == good || f["v6"] == good
	if o.Sections["reach"] && !inet && (f["v4"] != na || f["v6"] != na) {
		switch f["gw"] {
		case bad:
			add(2, "gateway unreachable — link / Wi-Fi / DHCP lease (try: renew lease, rejoin network)")
		case good:
			add(2, "gateway ok, internet not — upstream/ISP outage or captive portal")
		default:
			add(2, "no internet path (no IP reachable)")
		}
	}
	if f["portal"] == meh {
		add(2, "captive portal likely — open http://captive.apple.com in a browser and log in")
	}
	if o.Sections["dns"] {
		switch {
		case f["dns-sys"] == bad && f["dns-pub"] == bad && inet:
			add(2, "IPs reachable but DNS fails everywhere — UDP/53 blocked or intercepted? try -tcp, or DoH")
		case f["dns-sys"] == bad && f["dns-pub"] == good:
			add(2, "public DNS works, system resolver doesn't — OS resolver/stub/VPN DNS config (netcheck info -v)")
		case f["dns-sys"] == meh:
			add(1, "system resolver slow")
		}
		if f["dns-lan"] == bad {
			add(1, "DHCP/LAN DNS server failing — bypass it (public or stub upstream)")
		} else if f["dns-lan"] == meh {
			add(1, "DHCP/LAN DNS server slow")
		}
		if f["dns-ts"] == bad {
			add(1, "tailnet DNS (100.100.100.100) failing — tailscale status")
		}
		if f["nx"] == meh {
			add(1, "a resolver answers for .invalid — NXDOMAIN hijacking")
		}
	}
	if o.Sections["reach"] && inet && f["v6"] == bad && !o.No6 {
		v.notes = append(v.notes, "no IPv6 (fine if this network is v4-only)")
	}
	if len(v.notes) == 0 {
		v.notes = []string{"all good"}
	}
	return v
}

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

func runExternal(cmd string, args []string) int {
	bin := "netcheck-" + cmd
	path := ""
	if h, err := os.UserHomeDir(); err == nil {
		cand := filepath.Join(h, ".config", "netcheck", "libexec", bin)
		if fi, err := os.Stat(cand); err == nil && fi.Mode()&0o111 != 0 && fi.Mode()&0o022 == 0 {
			path = cand // owner-writable only; group/world-writable plugins are ignored
		}
	}
	if path == "" {
		p, err := exec.LookPath(bin)
		if err != nil {
			fmt.Fprintf(os.Stderr, "netcheck: unknown command %q (no %s found)\n\n", cmd, bin)
			usage(os.Stderr)
			return 3
		}
		path = p
	}
	c := exec.Command(path, args...)
	c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
	c.Env = append(os.Environ(), "NETCHECK_VERSION="+version, "NETCHECK_LOG_FILE="+logFile())
	if err := c.Run(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return ee.ExitCode()
		}
		fmt.Fprintln(os.Stderr, "netcheck:", err)
		return 3
	}
	return 0
}
