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
	Cmd     string  `json:"cmd,omitempty"` // deeper-inspection hint, e.g. "dig @9.9.9.9 example.com"
}

type Opts struct {
	Timeout  time.Duration
	JSON     bool
	V        int  // -v count: 1 more rows, 2 stages/sources, 3 raw output inline
	Verbose  bool // V >= 1
	No6      bool
	TCP      bool
	Log      bool
	Color    bool
	Hints    bool
	Explain  bool
	Names    []string
	Servers  []string
	Phases   []string        // selected, canonical order
	Sections map[string]bool // selected: printed and judged
	Run      map[string]bool // selected + implicit deps: gathered
	Profile  string
	Prof     *Profile // resolved from Profile + Settings.Profiles (+ -4)
	Order    string   // phase | arrival
	Focus    map[string]bool
	Iface    []string
	Settings *Settings
	Raw      *rawLog
}

type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ",") }
func (l *listFlag) Set(v string) error { *l = append(*l, strings.Split(v, ",")...); return nil }

func main() { os.Exit(cli(os.Args[1:])) }

func cli(args []string) int {
	cmd := "netcheck" // bare: profile quick; only an explicit `check` means all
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
	if _, ok, _ := parsePhases(cmd); ok {
		return runCheck("phases", append([]string{cmd}, args...))
	}
	switch cmd {
	case "netcheck", "check":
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
	fmt.Fprint(w, `netcheck — never-wait network triage   (contract: docs/specs/cli.md)

usage: netcheck [PHASES | command] [flags] [name...] [-- name...]

phases   reach,dns,pub,net,wifi,arp   (run in that order; needs run silently)
  dns            one phase            reach,dns     a list
  ..pub          up to and including  net..         from, onward
  dns..net       a range              info          alias for net

commands
  (none)     every phase, profile quick
  check      every phase (or check PHASES), profile all — the long run
  history    summarize logged runs (-n N, -by-net)
  version
  <other>    runs netcheck-<other> from ~/.config/netcheck/libexec or PATH

flags
  -t, -timeout D       per-probe cap (default 2s); nothing waits longer
  -v / -vv / -vvv      more rows / stages + setting sources / raw output inline
  -p, -profile NAME    quick | all | a profile from config.json;  -a, -all = -profile=all
  -order phase|arrival -S = arrival (print rows as probes return)
  -focus PHASES        highlight phases
  -i, -iface LIST      interfaces to show (globs ok)
  -name N, -server IP  names to resolve / extra DNS servers;  -tcp  also TCP/53
  -4                   skip IPv6
  -json                JSON lines, then a summary record
  -explain             print each row's deeper command on its own line
  -[no-]log -[no-]hints -[no-]color
                       each also settable in ~/.config/netcheck/config.json and NETCHECK_<KEY>
                       precedence: built-in < config < env < flag

exit: 0 ok · 1 warnings · 2 broken · 3 usage
`)
}

func runCheck(cmd string, args []string) int {
	set, err := loadSettings(configPath(), os.Getenv)
	if err != nil {
		fmt.Fprintln(os.Stderr, "netcheck: config:", err)
		return 3
	}
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.Usage = func() { usage(os.Stderr) }
	o := &Opts{Settings: set}
	var v countFlag
	fs.Var(&v, "v", "")
	fs.Var(&v, "verbose", "")
	fs.DurationVar(&o.Timeout, "t", 2*time.Second, "")
	fs.DurationVar(&o.Timeout, "timeout", 2*time.Second, "")
	fs.BoolVar(&o.JSON, "json", false, "")
	fs.BoolVar(&o.No6, "4", false, "")
	fs.BoolVar(&o.TCP, "tcp", false, "")
	fs.BoolVar(&o.Explain, "explain", false, "")
	var names, servers listFlag
	fs.Var(&names, "name", "")
	fs.Var(&servers, "server", "")
	// layered settings: --key / --no-key for switches, --key=VAL for strings
	for _, k := range []string{"log", "hints", "color"} {
		fs.Bool(k, false, "")
		fs.Bool("no-"+k, false, "")
	}
	for _, k := range []string{"profile", "order", "focus", "iface"} {
		fs.String(k, "", "")
	}
	fs.String("p", "", "")    // --profile
	fs.String("i", "", "")    // --iface
	fs.Bool("a", false, "")   // --all  = --profile=all
	fs.Bool("all", false, "") //
	fs.Bool("S", false, "")   // --order=arrival
	phasesFlag := fs.String("phases", "", "")

	// "--" ends flags and phase tokens: everything after it is a name
	var tail []string
	for i, a := range args {
		if a == "--" {
			args, tail = args[:i], args[i+1:]
			break
		}
	}
	args = expandV(args)
	phaseTok := ""
	if cmd == "phases" && len(args) > 0 {
		phaseTok, args = args[0], args[1:]
	}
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
		if phaseTok == "" && cmd != "phases" && len(names) == 0 {
			if _, ok, _ := parsePhases(rest[0]); ok {
				phaseTok, args = rest[0], rest[1:]
				continue
			}
		}
		names = append(names, rest[0])
		args = rest[1:]
	}
	names = append(names, tail...)
	if *phasesFlag != "" {
		phaseTok = *phasesFlag
	}

	if cmd == "check" {
		set.SetFlag("profile", "all") // explicit check = the long run
	}
	fs.Visit(func(f *flag.Flag) {
		switch k := f.Name; k {
		case "log", "hints", "color":
			set.SetFlag(k, "on")
		case "no-log", "no-hints", "no-color":
			set.SetFlag(strings.TrimPrefix(k, "no-"), "off")
		case "profile", "order", "focus", "iface":
			set.SetFlag(k, f.Value.String())
		case "p":
			set.SetFlag("profile", f.Value.String())
		case "i":
			set.SetFlag("iface", f.Value.String())
		case "a", "all":
			set.SetFlag("profile", "all")
		case "S":
			set.SetFlag("order", "arrival")
		}
	})

	o.Phases = phaseOrder
	if phaseTok != "" {
		sel, ok, err := parsePhases(phaseTok)
		if !ok || err != nil {
			if err == nil {
				err = fmt.Errorf("not a phase list: %q (phases: %s)", phaseTok, strings.Join(phaseOrder, ","))
			}
			fmt.Fprintln(os.Stderr, "netcheck:", err)
			return 3
		}
		o.Phases = sel
	}
	o.Sections = map[string]bool{}
	for _, p := range o.Phases {
		o.Sections[p] = true
	}
	o.Run = withDeps(o.Phases)

	if len(names) == 0 {
		names = listFlag{"example.com"}
	}
	o.Names, o.Servers = names, servers
	o.V = int(v)
	o.Verbose = o.V >= 1
	o.Profile, _ = set.Str("profile")
	if o.Prof, err = resolveProfile(o.Profile, set.Profiles, o.No6); err != nil {
		fmt.Fprintln(os.Stderr, "netcheck:", err)
		return 3
	}
	o.Order, _ = set.Str("order")
	o.Log, _ = set.Bool("log")
	o.Hints, _ = set.Bool("hints")
	o.Focus = map[string]bool{}
	if f, _ := set.Str("focus"); f != "" {
		if sel, ok, _ := parsePhases(f); ok {
			for _, p := range sel {
				o.Focus[p] = true
			}
		}
	}
	if f, _ := set.Str("iface"); f != "" {
		o.Iface = strings.Split(f, ",")
	}
	colorSet, _ := set.Str("color")
	switch c, ok := parseBool(colorSet); {
	case ok:
		o.Color = c && !o.JSON
	default: // auto
		o.Color = os.Getenv("NO_COLOR") == "" && !o.JSON && isTTY(os.Stdout)
	}
	o.Raw = &rawLog{}
	return check(o)
}

// ---------------------------------------------------------------- runner

type Runner struct {
	o   *Opts
	out chan Result
	wg  sync.WaitGroup

	mu     sync.Mutex
	pend   map[string]int  // running probes per phase
	sealed map[string]bool // no more probes will be spawned in the phase
	fired  map[string]bool // done sentinel sent
}

// phaseDoneKind marks a sentinel Result: every row of Section has been emitted.
const phaseDoneKind = "phase-done"

func newRunner(o *Opts) *Runner {
	return &Runner{o: o, out: make(chan Result, 64),
		pend: map[string]int{}, sealed: map[string]bool{}, fired: map[string]bool{}}
}

// spawn runs f concurrently, outside any phase's accounting.
func (r *Runner) spawn(f func()) {
	r.wg.Add(1)
	go func() { defer r.wg.Done(); f() }()
}

// spawnIn runs f concurrently, counted against phase ph.
func (r *Runner) spawnIn(ph string, f func()) {
	r.mu.Lock()
	r.pend[ph]++
	r.mu.Unlock()
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		f()
		r.mu.Lock()
		r.pend[ph]--
		fire := r.pend[ph] == 0 && r.sealed[ph] && !r.fired[ph]
		r.fired[ph] = r.fired[ph] || fire
		r.mu.Unlock()
		if fire {
			r.out <- Result{Section: ph, Kind: phaseDoneKind}
		}
	}()
}

// seal declares that no more probes will be spawned in ph.
func (r *Runner) seal(ph string) {
	r.mu.Lock()
	r.sealed[ph] = true
	fire := r.pend[ph] == 0 && !r.fired[ph]
	r.fired[ph] = r.fired[ph] || fire
	r.mu.Unlock()
	if fire {
		r.out <- Result{Section: ph, Kind: phaseDoneKind}
	}
}
func (r *Runner) emit(x Result) { r.out <- x }

func check(o *Opts) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 2*o.Timeout+2*time.Second)
	defer cancel()
	ctx = withRaw(ctx, o.Raw)

	start := time.Now()
	r := newRunner(o)
	pr := &printer{o: o, w: os.Stdout}
	pr.header()

	var results []Result
	done := make(chan struct{})
	go func() {
		for x := range r.out {
			if x.Kind == phaseDoneKind || !o.Sections[x.Section] {
				continue
			}
			pr.row(x)
			results = append(results, x)
		}
		close(done)
	}()

	// Phases that need net are sealed only once net has spawned their dependent probes.
	var ni *NetInfo
	if o.Run["net"] {
		r.spawnIn("net", func() {
			ni = gatherNet(ctx, o.Verbose) // ~tens of ms; gates gateway + DHCP-DNS probes
			r.emitNet(ni)
			r.dependent(ctx, ni)
			for _, ph := range phaseOrder {
				if needsNet(ph) {
					r.seal(ph)
				}
			}
		})
	}
	if o.Run["reach"] {
		r.reach(ctx)
	}
	if o.Run["dns"] {
		r.dnsBase(ctx)
	}
	for _, ph := range phaseOrder {
		if !needsNet(ph) || !o.Run["net"] {
			r.seal(ph)
		}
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
