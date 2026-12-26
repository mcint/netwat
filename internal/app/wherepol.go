package app

// When to ask the Location helper during a check (docs/specs/cli.md
// § where, Policy). Asking costs a Touch ID and a question to Apple, so the
// default asks once per new network, and on a hotspot only when the Mac has
// probably moved. Every answer is kept, which is how it learns.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/mcint/netcheck/internal/store"
	"github.com/mcint/netcheck/internal/termsafe"
)

// ---------------------------------------------------------------- hotspots

// expensiveIf reads `ifconfig -v IF`: macOS flags an interface EXPENSIVE when
// it recognises a personal hotspot or a metered network.
func expensiveIf(out string) bool {
	for _, l := range strings.Split(out, "\n") {
		if f, ok := strings.CutPrefix(strings.TrimSpace(l), "eflags="); ok {
			return strings.Contains(strings.NewReplacer("<", ",", ">", ",").Replace(f), ",EXPENSIVE,")
		}
	}
	return false
}

const (
	iphoneLAN = "172.20.10.0/28" // every iPhone hotspot uses this range
	travelM   = 2000.0           // fixes this far apart: the network moves
	samePlM   = 500.0            // fixes this close: the Mac did not
	nearM     = 250.0            // close enough to a known spot to name it
)

// travels: does this network move with a device? Strongest evidence first.
func travels(fp netFP, k *knownNet) (bool, string) {
	if k != nil && k.Moves != nil {
		return *k.Moves, "you said so"
	}
	if k != nil {
		for i, a := range k.Fixes {
			for _, b := range k.Fixes[i+1:] {
				if a.Err == "" && b.Err == "" && distance(a.locFix, b.locFix) > travelM+a.Acc+b.Acc {
					return true, "seen in places far apart"
				}
			}
		}
	}
	switch {
	case fp.LAN == iphoneLAN:
		return true, "the address range of iPhone hotspots"
	case fp.Metered:
		return true, "macOS marks it as a hotspot or metered"
	}
	return false, ""
}

// distance in metres (haversine).
func distance(a, b locFix) float64 {
	rad := math.Pi / 180
	dLat, dLon := (b.Lat-a.Lat)*rad, (b.Lon-a.Lon)*rad
	h := math.Pow(math.Sin(dLat/2), 2) + math.Cos(a.Lat*rad)*math.Cos(b.Lat*rad)*math.Pow(math.Sin(dLon/2), 2)
	return 2 * 6371000 * math.Asin(math.Min(1, math.Sqrt(h)))
}

// ---------------------------------------------------------------- fixes

// fixNote is one attempt: a location, or why there was none.
type fixNote struct {
	locFix
	At  time.Time
	Net string
	Tag string // the +tags given with it, comma-separated
}

// loadFixes returns every attempt by network, newest first.
func loadFixes(s store.Store) (map[string][]fixNote, error) {
	rows, err := s.Query("SELECT ts, net, tag, lat, lon, acc, ssid, err FROM fixes ORDER BY rowid DESC")
	if err != nil {
		return nil, err
	}
	out := map[string][]fixNote{}
	for _, r := range rows {
		f := fixNote{Net: r.RawUnsafeToPrint("net"), Tag: r.Str("tag"), locFix: locFix{Err: r.Str("err"), SSID: r.Str("ssid")}}
		f.At, _ = time.Parse(time.RFC3339Nano, r.Str("ts"))
		if !r.Null("lat") {
			f.Lat, f.Lon, f.Acc = r.Float("lat"), r.Float("lon"), r.Float("acc")
		} else if f.Err == "" {
			f.Err = "no location"
		}
		out[f.Net] = append(out[f.Net], f)
	}
	return out, nil
}

// stayed counts how many re-tests in a row found the Mac where it already was.
func stayed(fs []fixNote) int {
	var ok []fixNote
	for _, f := range fs {
		if f.Err == "" {
			ok = append(ok, f)
		}
	}
	n := 0
	for i := 0; i+1 < len(ok) && distance(ok[i].locFix, ok[i+1].locFix) <= samePlM+ok[i].Acc+ok[i+1].Acc; i++ {
		n++
	}
	return n
}

// nearSpot names the closest known spot: a place with a saved location, or an
// earlier fix that was given a +tag.
func nearSpot(nets []knownNet, f locFix) string {
	best, name := nearM+f.Acc, ""
	try := func(n string, g locFix) {
		if d := distance(f, g); n != "" && d <= best {
			best, name = d, n
		}
	}
	for _, k := range nets {
		if k.Fix != nil {
			try(k.Place, *k.Fix)
		}
		for _, x := range k.Fixes {
			if x.Err == "" && x.Tag != "" {
				try("+"+strings.ReplaceAll(x.Tag, ",", " +"), x.locFix)
			}
		}
	}
	return name
}

// ---------------------------------------------------------------- policy

type whereCtx struct {
	Full   bool // a whole run, not one phase
	TTY    bool // a person is there to answer
	Online bool // without internet there is nothing to ask
	Travel bool
	HasFix bool      // this network already has its location
	Last   time.Time // the last attempt on this network, answered or not
	Stayed int       // re-tests in a row that found the Mac in the same spot
	Woke   time.Time // the last wake from sleep
	Now    time.Time
}

const (
	reaskNew   = 24 * time.Hour   // after a refusal on a new network
	retestMin  = 30 * time.Minute // hotspot: never sooner than this
	retestIdle = 12 * time.Hour   // hotspot: without a sleep in between
	retestMax  = 24 * time.Hour
)

// askWhere decides for one check, and says why (shown with -vv).
func askWhere(policy string, c whereCtx) (bool, string) {
	switch {
	case policy == "never":
		return false, "policy is never"
	case !c.TTY:
		return false, "nobody at a terminal to answer"
	case !c.Full:
		return false, "only whole runs ask"
	case !c.Online:
		return false, "no internet"
	case policy == "always":
		return true, "policy is always"
	}
	since := c.Now.Sub(c.Last)
	if !c.Travel {
		switch {
		case c.HasFix:
			return false, "this network's location is known"
		case !c.Last.IsZero() && since < reaskNew:
			return false, "asked recently, no location given"
		}
		return true, "new network"
	}
	if policy == "new" {
		return false, "hotspot, and policy is new"
	}
	if c.Last.IsZero() {
		return true, "first time on this hotspot"
	}
	// mostly the Mac has not moved: each re-test that confirms it doubles the wait
	wait := min(retestMin<<min(c.Stayed, 10), retestMax)
	switch {
	case since < wait:
		return false, fmt.Sprintf("hotspot, asked %s ago (waiting %s)", since.Round(time.Minute), wait)
	case c.Woke.After(c.Last):
		return true, "hotspot, and this Mac has slept since the last fix"
	case since >= retestIdle:
		return true, "hotspot, and the last fix is old"
	}
	return false, "hotspot, awake since the last fix: probably not moved"
}

var wakeRe = regexp.MustCompile(`sec = (\d+)`)

func lastWake(ctx context.Context) time.Time {
	m := wakeRe.FindStringSubmatch(sh(ctx, "sysctl", "-n", "kern.waketime"))
	if m == nil {
		return time.Time{}
	}
	n, _ := strconv.ParseInt(m[1], 10, 64)
	return time.Unix(n, 0)
}

// atTerminal: someone can answer. Stricter than isTTY, which /dev/null passes.
var atTerminal = func() bool { return isTerminal(os.Stdin.Fd()) && isTerminal(os.Stdout.Fd()) }

// whereRun is the last step of a check: the results are already on screen, so
// the question never holds them up. The exit code never depends on it.
func whereRun(ctx context.Context, w io.Writer, o *Opts, ni *NetInfo, v Verdict, logged bool) {
	explicit := false // --where on this very command line
	if o.Settings != nil {
		_, src := o.Settings.Str("where")
		explicit = src == "flag" && o.Where != "never"
	}
	if o.Where == "never" || ctx.Err() != nil || (findPlugin("where") == "" && !explicit) {
		return
	}
	c := whereCtx{Full: len(o.Phases) == len(phaseOrder), Now: time.Now(),
		TTY:    !o.JSON && atTerminal(),
		Online: v.facts["v4"] == good || v.facts["v6"] == good}
	if explicit {
		c.Full, c.TTY, c.Online = true, true, true
	}
	say := func(f string, a ...any) { fmt.Fprintf(w, "  where: "+f+"\n", a...) }
	if ok, why := askWhere("always", c); !ok { // cheap reasons first: no database, no scan
		if o.V >= 2 {
			say("not asking: %s", why)
		}
		return
	}
	fp := fingerprint(ni, rawNeighs(o.Raw))
	if ni == nil {
		fp = placeScan()
	}
	s, err := openHistory(dbPath())
	if err != nil {
		say("%s", termsafe.Line(err.Error()))
		return
	}
	defer s.Close()
	nets, err := loadNets(s)
	if err != nil {
		say("%s", termsafe.Line(err.Error()))
		return
	}
	k := matchPlace(nets, fp).Net
	c.Travel, _ = travels(fp, k)
	c.Woke = lastWake(ctx)
	if k != nil {
		c.HasFix, c.Stayed = k.Fix != nil, stayed(k.Fixes)
		if len(k.Fixes) > 0 {
			c.Last = k.Fixes[0].At
		}
	}
	ask, why := askWhere(o.Where, c)
	if explicit && o.Where == "always" {
		why = "you asked"
	}
	if !ask {
		if o.V >= 2 {
			say("not asking: %s", why)
		}
		return
	}
	say("%s; asking for a location (Ctrl-C skips)", why)
	run := int64(0)
	if logged {
		run, _ = resolveRun(s, "-1")
	}
	msg, err := takeFix(ctx, s, nets, fp, run, o.Tags, c.Travel)
	if err != nil {
		msg = "no location: " + err.Error()
	}
	say("%s", termsafe.Line(msg))
}

// takeFix asks the helper and records the attempt. A location is attached to
// the network only when the network stays put.
func takeFix(ctx context.Context, s store.Store, nets []knownNet, fp netFP, run int64, tags []string, travel bool) (string, error) {
	f, ferr := whereFix(ctx)
	now, id := time.Now(), fp.id()
	if k := matchPlace(nets, fp).Net; ferr == nil && k != nil && k.Fix != nil && distance(*f, *k.Fix) > travelM+f.Acc+k.Fix.Acc {
		travel = k.Moves == nil || *k.Moves // it was somewhere else before: keep that, and stop trusting it to stay
	}
	var ref any
	if run > 0 {
		ref = run
	}
	st := []store.Stmt{}
	if id != "none" {
		st = learnStmts(fp, now, 0)
	}
	args := []any{now.Format(time.RFC3339Nano), id, ref, strings.Join(tags, ",")}
	if ferr != nil {
		args = append(args, nil, nil, nil, "", clean(ferr.Error()))
	} else {
		args = append(args, f.Lat, f.Lon, f.Acc, clean(f.SSID), "")
	}
	st = append(st, store.Stmt{SQL: "INSERT INTO fixes(ts, net, run_id, tag, lat, lon, acc, ssid, err) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)", Args: args})
	stays := strongID(id) && !travel
	if ferr == nil && stays {
		st = append(st, store.Stmt{SQL: "UPDATE nets SET lat = ?, lon = ?, acc = ?, ssid = ? WHERE key = ?",
			Args: []any{f.Lat, f.Lon, f.Acc, clean(f.SSID), id}})
	}
	if err := s.Exec(st...); err != nil {
		return "", err
	}
	if ferr != nil {
		return "", ferr
	}
	msg := f.String()
	if p := nearSpot(nets, *f); p != "" {
		msg += " · near " + p
	}
	switch {
	case stays:
		return msg + " · saved with this network", nil
	case travel:
		return msg + " · noted for now only: this network travels", nil
	}
	return msg + " · noted for now only", nil
}

// whereFix asks the helper, which may show the Location and Touch ID prompts.
func whereFix(ctx context.Context) (*locFix, error) {
	bin := findPlugin("where")
	if bin == "" {
		return nil, errors.New("no netcheck-where helper: build it with helper/where/build.sh")
	}
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, bin, "--json")
	c.Cancel = func() error { return c.Process.Signal(syscall.SIGTERM) } // the launcher withdraws the prompt
	c.WaitDelay = 2 * time.Second
	out, err := c.Output()
	var f locFix
	switch jerr := json.Unmarshal(out, &f); {
	case errors.Is(ctx.Err(), context.Canceled):
		return nil, errors.New("skipped")
	case jerr == nil && f.Err != "":
		return nil, errors.New(f.Err)
	case err != nil || jerr != nil || (f.Lat == 0 && f.Lon == 0):
		return nil, errors.New("the netcheck-where helper gave no location")
	}
	return &f, nil
}
