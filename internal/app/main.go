// netcheck — fast, never-wait network triage: reach → dns → local config.
// Everything runs concurrently; rows stream as they finish; a verdict closes.
package app

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mcint/netcheck/internal/termsafe"
)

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
	Cmd     string  `json:"cmd,omitempty"`   // deeper-inspection hint, e.g. "dig @9.9.9.9 example.com"
	QType   string  `json:"qtype,omitempty"` // dns: the record type asked, when dns(…) named types (also the last word of Name)
	// dns: how a direct query travelled: udp | tcp | dot | doh; empty on the system path
	Transport string `json:"transport,omitempty"`

	Provider string `json:"-"` // the probe's provider word, for the defensive row filter (select.go)
}

type Opts struct {
	Timeout  time.Duration
	JSON     bool
	V        int      // -v count: 1 more rows, 2 stages/sources, 3 raw output inline
	Verbose  bool     // V >= 1
	Where    string   // Location helper policy: auto | new | always | never
	Tags     []string // +NAME words: one-off notes on this run
	Place    string   // --place=NAME: name the network this run was on
	No6      bool     // -4: only IPv4
	No4      bool     // -6: only IPv6
	TCP      bool
	Log      bool
	Color    bool
	Hints    bool
	Explain  bool
	Names    []string
	Servers  []string
	Types    []string        // dns record types from dns(…); empty: one combined A+AAAA lookup per server
	Phases   []string        // selected, canonical order
	Sel      *Selection      // parsed selection token: per-phase filters, escalating parts
	Escalate bool            // the escalate setting: '+' on every part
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

// optFlag: a flag whose value is optional; bare means "on".
type optFlag struct{ v string }

func (f *optFlag) String() string     { return f.v }
func (f *optFlag) Set(v string) error { f.v = v; return nil }
func (f *optFlag) IsBoolFlag() bool   { return true }

type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ",") }
func (l *listFlag) Set(v string) error { *l = append(*l, strings.Split(v, ",")...); return nil }

// Main runs the CLI and returns its exit code. devN and bundleRev are link-time
// stamps from cmd/netcheck (see version.go).
func Main(args []string, devN, bundleRev string) int {
	version = buildVersion(devN, bundleRev)
	return cli(args)
}

func cli(args []string) int {
	cmd := "netcheck" // bare: profile quick; only an explicit `check` means all
	if len(args) > 0 {
		switch args[0] {
		case "-V", "--version":
			args[0] = "version"
		case "-h", "--help":
			args[0] = "help"
		}
		cmd, args = splitCommand(args) // the command word may follow flags
		var tags []string
		for strings.HasPrefix(cmd, "+") { // ... and +tags
			tags = append(tags, cmd)
			cmd, args = splitCommand(args)
		}
		args = append(tags, args...)
	}
	if _, ok, _ := parseSelection(cmd); ok {
		return runCheck("phases", append([]string{cmd}, args...))
	}
	switch cmd {
	case "netcheck", "check":
		return runCheck(cmd, args)
	case "history":
		return runHistory(args)
	case "oui":
		return runOUI(args)
	case "place":
		return runPlace(args)
	case "lan":
		return runLAN(args)
	case "config":
		return runConfig(args)
	case "version":
		fmt.Printf("netcheck %s %s/%s\n", version, runtime.GOOS, runtime.GOARCH)
		return 0
	case "help":
		if len(args) > 0 && (args[0] == "select" || args[0] == "selection" || args[0] == "examples") {
			helpSelect(os.Stdout)
			return 0
		}
		usage(os.Stdout)
		return 0
	}
	if findPlugin(cmd) == "" && looksLikeName(cmd) {
		return runCheck("netcheck", append([]string{cmd}, args...)) // `netcheck github.com`
	}
	return runExternal(cmd, args)
}

// splitCommand finds the command word anywhere after leading flags
// (`netcheck --no-log check dns`), skipping the values of flags that take one.
// With no command word it returns "netcheck" (the bare default run).
func splitCommand(args []string) (string, []string) {
	takesValue := map[string]bool{"t": true, "timeout": true, "name": true, "server": true, "profile": true,
		"p": true, "order": true, "focus": true, "iface": true, "i": true, "phases": true, "place": true, "run": true, "since": true, "net": true}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			break
		}
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			if name := strings.TrimLeft(a, "-"); !strings.Contains(name, "=") && takesValue[name] {
				i++ // its value
			}
			continue
		}
		rest := append(append([]string{}, args[:i]...), args[i+1:]...)
		if len(rest) == 0 {
			rest = nil
		}
		return a, rest
	}
	return "netcheck", args
}

// looksLikeName: a bare first word that is an IP or a dotted hostname is a name
// to check, not a plugin, unless a netcheck-<word> plugin exists.
func looksLikeName(s string) bool {
	if _, err := netip.ParseAddr(s); err == nil {
		return true
	}
	if !strings.Contains(s, ".") || strings.Contains(s, "..") || strings.HasPrefix(s, ".") {
		return false
	}
	for _, r := range s {
		if !(r == '.' || r == '-' || r == '_' || r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z') {
			return false
		}
	}
	return true
}

// findPlugin: ~/.config/netcheck/libexec/netcheck-<cmd> (owner-writable only), then PATH.
func findPlugin(cmd string) string {
	bin := "netcheck-" + cmd
	if h, err := os.UserHomeDir(); err == nil {
		cand := filepath.Join(h, ".config", "netcheck", "libexec", bin)
		if fi, err := os.Stat(cand); err == nil && fi.Mode()&0o111 != 0 && fi.Mode()&0o022 == 0 {
			return cand // group/world-writable plugins are ignored
		}
	}
	if p, err := exec.LookPath(bin); err == nil {
		return p
	}
	return ""
}

func usage(w io.Writer) {
	fmt.Fprint(w, `netcheck — never-wait network triage   (contract: docs/specs/cli.md)

usage: netcheck [PHASES | command] [flags] [name...] [-- name...]

phases   reach,dns,pub,net,wifi,arp   (run in that order; needs run silently)
  dns            one phase            reach,dns     a list
  ..pub          up to and including  net..         from, onward
  dns..net       a range              info          alias for net
  PHASES:F[:F…]  ':' narrows          :quad9        a filter on every phase it fits
  dns:(cf,q9)    alternatives         reach:v4,dns:cf  per-part filters
  dns(HTTPS,TXT) record types         dns:9.9.9.10  an IP overrides the targets
  dns:github.com a name to resolve    dns+          on failure, rerun earlier phases
  filters: quad9 q9 cloudflare cf google opendns ipify <captive name> · v4 v6 ·
           gw internet sys public lan ts stub os custom · tcp icmp captive lookup canary
  types:   A AAAA HTTPS SVCB TXT MX NS CNAME SOA CAA (default: one A+AAAA lookup)

commands
  (none)     every phase, profile quick
  check      every phase (or check PHASES), profile all — the long run
  help select  selection grammar with worked examples (shell-safe first)
  history    summarize logged runs (-n N, -by-net)
  place      which known network is this? one line: NAME ID (ID alone if unnamed)
  +NAME      tag this run with where you are, one-off (place +NAME: tag without checks)
  place save NAME   name this network (--last: the last logged one, no scan);  place list
  lan        devices on this network, now and from history; sends nothing (--names, --sweep do)
  lan dns    each LAN DNS server: what it answers, which names it knows
  history diff [A] [B]   rows + raw command output that changed (default: last two runs)
  oui [path|update|clear]  the OUI vendor database: which file, fetch Wireshark's manuf, remove the cache
  config     every setting and the layer that set it;  config set KEY VALUE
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
  -place NAME          name the network this run was on (see: place -h)
  -w, -where[=POLICY]  ask the Location helper now, or auto|new|always|never (-no-where)
  -q, -[no-]quiet      hide the # command hints (NETCHECK_QUIET, "quiet": true); -hints still wins
  -[no-]log -[no-]hints -[no-]color -[no-]escalate (escalate: + on every part)
                       every --KEY is also NETCHECK_<KEY> and a key in the config file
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
	fs.BoolVar(&o.JSON, "json", false, "") // per call by design: not a setting
	only4, only6 := fs.Bool("4", false, ""), fs.Bool("6", false, "")
	var names, servers listFlag
	fs.Var(&names, "name", "")
	fs.Var(&servers, "server", "")
	// layered settings: --key / --no-key for switches, --key=VAL for strings
	for _, x := range settingTable {
		switch {
		case x.Key == "name" || x.Key == "server" || x.Key == "verbose": // repeatable, above
		case x.Kind == "bool" || x.Key == "color":
			fs.Bool(x.Key, false, "")
			fs.Bool("no-"+x.Key, false, "")
		case x.Key == "where":
			fs.Var(&optFlag{}, "where", "") // --where alone means always
			fs.Bool("no-where", false, "")
		default:
			fs.String(x.Key, "", "")
		}
	}
	fs.String("t", "", "") // --timeout
	fs.Var(&optFlag{}, "w", "")
	fs.StringVar(&o.Place, "place", "", "")
	fs.Bool("q", false, "")   // --quiet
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
			if _, ok, _ := parseSelection(rest[0]); ok {
				phaseTok, args = rest[0], rest[1:]
				continue
			}
		}
		if args = rest[1:]; strings.HasPrefix(rest[0], "+") { // +cafe: a one-off tag, never a hostname
			o.Tags = append(o.Tags, rest[0])
			continue
		}
		names = append(names, rest[0])
	}
	names = append(names, tail...)
	if o.Tags, err = parseTags(o.Tags); err != nil {
		fmt.Fprintln(os.Stderr, "netcheck:", err)
		return 3
	}
	if *phasesFlag != "" {
		phaseTok = *phasesFlag
	}

	if o.Place != "" {
		if err := validPlace(o.Place); err != nil {
			fmt.Fprintln(os.Stderr, "netcheck:", err)
			return 3
		}
	}
	if cmd == "check" {
		set.SetFlag("profile", "all") // explicit check = the long run
	}
	fs.Visit(func(f *flag.Flag) {
		switch k := f.Name; k {
		case "q":
			set.SetFlag("quiet", f.Value.String())
		case "t":
			set.SetFlag("timeout", f.Value.String())
		case "w":
			set.SetFlag("where", f.Value.String())
		case "v", "verbose":
			set.SetFlag("verbose", strconv.Itoa(min(int(v), 3)))
		case "name":
			set.SetFlag("name", names.String())
		case "server":
			set.SetFlag("server", servers.String())
		default:
			if _, ok := settingFor(k); ok {
				set.SetFlag(k, f.Value.String())
			} else if off, ok := strings.CutPrefix(k, "no-"); ok && f.Value.String() == "true" {
				set.SetFlag(off, "off")
			}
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

	switch {
	case *only4 && *only6:
		fmt.Fprintln(os.Stderr, "netcheck: -4 and -6 are mutually exclusive")
		return 3
	case *only4:
		set.SetFlag("family", "v4")
	case *only6:
		set.SetFlag("family", "v6")
	}
	if err := set.check(); err != nil {
		fmt.Fprintln(os.Stderr, "netcheck:", termsafe.Line(err.Error()))
		return 3
	}
	if len(set.Unknown) > 0 {
		fmt.Fprintf(os.Stderr, "netcheck: %s: unknown settings ignored: %s (see: netcheck config)\n", set.Path, termsafe.Line(strings.Join(set.Unknown, " ")))
	}
	fam, _ := set.Str("family")
	o.No4, o.No6 = fam == "v6", fam == "v4"
	tmo, _ := set.Str("timeout")
	o.Timeout, _ = time.ParseDuration(tmo)
	o.TCP, _ = set.Bool("tcp")
	o.Explain, _ = set.Bool("explain")
	o.Where, _ = set.Str("where")

	o.Sel = allPhases()
	if phaseTok != "" {
		sel, ok, err := parseSelection(phaseTok)
		if !ok || err != nil {
			if err == nil {
				err = fmt.Errorf("not a phase list: %q (phases: %s)", phaseTok, strings.Join(phaseOrder, ","))
			}
			fmt.Fprintln(os.Stderr, "netcheck:", err)
			return 3
		}
		o.Sel = sel
	}
	o.Phases, o.Types = o.Sel.Phases, o.Sel.Types
	o.Sections = map[string]bool{}
	for _, p := range o.Phases {
		o.Sections[p] = true
	}
	o.Run = withDeps(o.Phases)

	names = append(listFlag(o.Sel.Names), names...) // hostname words (dns:github.com) are names
	if len(names) == 0 {
		names = set.List("name")
	}
	if len(names) == 0 {
		names = listFlag{builtinSettings["name"]}
	}
	o.Names, o.Servers = names, set.List("server")
	lvl, _ := set.Str("verbose")
	o.V, _ = strconv.Atoi(lvl)
	o.Verbose = o.V >= 1
	o.Profile, _ = set.Str("profile")
	if o.Prof, err = resolveProfile(o.Profile, set.Profiles, o.No6); err != nil {
		fmt.Fprintln(os.Stderr, "netcheck:", err)
		return 3
	}
	applyNo4(o.Prof, o.No4)

	o.Order, _ = set.Str("order")
	o.Log, _ = set.Bool("log")
	o.Hints = effectiveHints(set)
	o.Escalate, _ = set.Bool("escalate")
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

// famOK: whether a family survives -4 / -6.
func (o *Opts) famOK(fam string) bool {
	return !(fam == "6" && o.No6) && !(fam == "4" && o.No4)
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

	start := time.Now()
	pr := newPrinter(o, os.Stdout)
	pr.header()

	results, ni := runPass(ctx, o, pr)
	view := o // what the verdict and history cover: both passes when escalated
	if ctx.Err() == nil {
		if failed, more := escalation(o.Sel, o.Escalate, results); len(more) > 0 {
			pr.escalated(failed, more)
			rs2, ni2 := runPass(ctx, o.pass(more), pr) // only after the first pass, under its own cap
			results = append(results, rs2...)
			if ni == nil {
				ni = ni2
			}
			view = o.union(more)
		}
	}

	interrupted := errors.Is(context.Cause(ctx), context.Canceled)
	v := verdict(results, view)
	if interrupted {
		v.notes = append([]string{"interrupted — partial results"}, v.notes...)
	}
	dur := time.Since(start)
	logPath := ""
	if o.Log {
		logPath = saveRun(view, ni, results, v, dur)
	}
	if len(o.Tags) > 0 {
		pr.placeNotes = tagRun(o, ni, logPath != "")
	}
	if o.Place == "" {
		pr.place = placeOfRun(o, ni)
	} else {
		var notes []string
		pr.place, notes = nameRun(o, ni)
		pr.placeNotes = append(pr.placeNotes, notes...)
	}
	pr.summary(v, len(results), dur, ni, logPath)
	out := io.Writer(os.Stdout)
	if o.JSON {
		out = os.Stderr
	}
	whereRun(ctx, out, o, ni, v, logPath != "")
	return v.exit
}

// runPass runs o's phases once, every probe concurrently under one cap. It
// returns the selected rows in arrival order (printed through pr as the
// reorder buffer releases them) and the NetInfo, if net ran.
func runPass(sigctx context.Context, o *Opts, pr *printer) ([]Result, *NetInfo) {
	ctx, cancel := context.WithTimeout(sigctx, 2*o.Timeout+2*time.Second)
	defer cancel()
	ctx = withRaw(ctx, o.Raw)
	r := newRunner(o)

	var results []Result
	done := make(chan struct{})
	go func() {
		results = consume(ctx, r.out, o, pr.row) // reorder buffer: print order only
		close(done)
	}()

	// Phases that need net are sealed only once net has spawned their dependent probes.
	var ni *NetInfo
	if o.Run["net"] {
		r.spawnIn("net", func() {
			ni = gatherNet(ctx, o.Verbose) // ~tens of ms; gates gateway + DHCP-DNS probes
			r.emitNet(ni)
			r.dependent(ctx, ni)
			if o.Run["arp"] {
				r.arp(ctx, ni) // before the seal below, so arp's probe is counted
			}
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
	if o.Run["pub"] {
		r.pub(ctx)
	}
	if o.Run["wifi"] {
		r.wifi(ctx)
	}
	for _, ph := range phaseOrder {
		if !needsNet(ph) || !o.Run["net"] {
			r.seal(ph)
		}
	}
	r.wg.Wait()
	close(r.out)
	<-done
	return results, ni
}

// ---------------------------------------------------------------- output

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
	skipped // every matching row was a Skip (e.g. no IPv6 route): shown as –, never "broken"
)

var factOrder = []string{"v4", "v6", "gw", "portal", "dns-sys", "dns-pub", "dns-lan", "dns-ts", "dns-custom", "nx",
	"pub-v4", "pub-v6", "pub-agree", "wifi", "gw-id"}

type Verdict struct {
	exit  int
	notes []string
	facts map[string]tri
}

// agg folds matching rows: best = any success wins; worst = any failure counts.
// Rows that are all Skip fold to skipped.
func agg(rs []Result, best bool, pred func(Result) bool) tri {
	out, sawSkip := na, false
	for _, x := range rs {
		if !pred(x) {
			continue
		}
		if x.Status == Skip {
			sawSkip = true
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
	if out == na && sawSkip {
		return skipped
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
		// an explicitly named server (--server, dns:IP) failing is never "all good"
		"dns-custom": agg(rs, false, is("dns", "lookup", "custom", "")),
		"nx":         agg(rs, false, is("dns", "canary", "", "")),
		// pub: best per family (any method answering counts); agree: worst (a Warn = methods disagree)
		"pub-v4":    agg(rs, true, func(x Result) bool { return x.Section == "pub" && x.Fam == "4" && x.Status != Warn }),
		"pub-v6":    agg(rs, true, func(x Result) bool { return x.Section == "pub" && x.Fam == "6" && x.Status != Warn }),
		"pub-agree": agg(rs, false, func(x Result) bool { return x.Section == "pub" && x.Status == Warn }),
		"wifi":      agg(rs, false, is("wifi", "", "", "")),
		"gw-id":     agg(rs, false, is("arp", "gateway", "", "")),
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
		// public DNS by transport: failing over some (dot/doh) but not others is a
		// finding (TLS to resolvers blocked or intercepted), never "all good"
		trBest := map[string]tri{}
		for _, tr := range []string{"udp", "tcp", "dot", "doh"} {
			trBest[tr] = agg(rs, true, func(x Result) bool {
				return x.Section == "dns" && x.Kind == "lookup" && x.Class == "public" && x.Transport == tr
			})
		}
		var failTr, okTr []string
		for _, tr := range []string{"udp", "tcp", "dot", "doh"} {
			switch trBest[tr] {
			case bad:
				failTr = append(failTr, tr)
			case good, meh:
				okTr = append(okTr, tr)
			}
		}
		switch {
		case len(failTr) > 0 && len(okTr) > 0:
			add(1, "public DNS fails over "+strings.Join(failTr, ", ")+" but works over "+strings.Join(okTr, ", ")+
				" — that transport is blocked or intercepted on this network")
		case f["dns-pub"] == bad && f["dns-sys"] == good:
			add(1, "public resolvers unreachable directly, but the system path works — outbound DNS to the internet filtered? (netcheck dns:public -v)")
		}
		if f["dns-custom"] == bad {
			var bads []string
			for _, x := range rs {
				if x.Section == "dns" && x.Class == "custom" && x.Status == Fail && !slices.Contains(bads, x.Target) {
					bads = append(bads, x.Target)
				}
			}
			add(1, "named DNS server failing: "+strings.Join(bads, ", "))
		}
		if f["dns-ts"] == bad {
			add(1, "tailnet DNS (100.100.100.100) failing — tailscale status")
		}
		if f["nx"] == meh {
			add(1, "a resolver answers for .invalid — NXDOMAIN hijacking")
		}
	}
	if o.Sections["pub"] {
		if f["pub-agree"] == meh {
			add(1, "public-IP methods disagree — a proxy or split path (netcheck pub -v)")
		}
		if inet && f["pub-v4"] == bad {
			add(1, "internet reachable but public IP lookup failed — DNS to whoami servers blocked or intercepted?")
		}
	}
	if o.Sections["wifi"] && f["wifi"] == meh {
		add(1, "Wi-Fi weak signal or not associated (netcheck wifi -v)")
	}
	if o.Sections["arp"] && f["gw-id"] == meh {
		add(1, "no gateway MAC on the default interface — ARP not resolving the gateway")
	}
	if len(rs) == 0 {
		add(1, "nothing ran — no checks selected or configured")
	}
	for _, ph := range o.Phases {
		if !o.Sections[ph] || len(rs) == 0 {
			continue
		}
		n := 0
		for _, x := range rs {
			if x.Section == ph {
				n++
			}
		}
		if n == 0 {
			add(1, ph+": no checks ran")
		}
	}
	if o.Sections["reach"] && f["v4"] == skipped && !o.No4 {
		v.notes = append(v.notes, "no IPv4 route (v6-only network)")
	}
	if o.Sections["reach"] && f["v6"] == skipped && !o.No6 {
		v.notes = append(v.notes, "no IPv6 route (v4-only network)")
	}
	if o.Sections["reach"] && inet && f["v6"] == bad && !o.No6 {
		v.notes = append(v.notes, "no IPv6 (fine if this network is v4-only)")
	}
	if len(v.notes) == 0 {
		v.notes = []string{"all good"}
	}
	return v
}

func runExternal(cmd string, args []string) int {
	bin := "netcheck-" + cmd
	path := findPlugin(cmd)
	if path == "" {
		fmt.Fprintf(os.Stderr, "netcheck: unknown command %q (no %s found)\n\n", cmd, bin)
		usage(os.Stderr)
		return 3
	}
	c := exec.Command(path, args...)
	c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
	c.Env = append(os.Environ(), "NETCHECK_VERSION="+version, "NETCHECK_LOG_FILE="+logFile(), "NETCHECK_DB="+dbPath())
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
