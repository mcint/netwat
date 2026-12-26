package app

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/mcint/netcheck/internal/store"
	"github.com/mcint/netcheck/internal/termsafe"
)

// ---------------------------------------------------------------- paths

// logFile is the v0.5 JSONL log: now only an import source, and still
// exported to plugins as NETCHECK_LOG_FILE for compatibility.
func logFile() string {
	if p := os.Getenv("NETCHECK_LOG_FILE"); p != "" {
		return p
	}
	return filepath.Join(stateDir(), "runs.jsonl")
}

// dbPath is the history database: $NETCHECK_DB, else under the XDG state dir.
func dbPath() string {
	if p := os.Getenv("NETCHECK_DB"); p != "" {
		return p
	}
	return filepath.Join(stateDir(), "history.db")
}

func stateDir() string {
	base := os.Getenv("XDG_STATE_HOME")
	if base == "" {
		h, _ := os.UserHomeDir()
		base = filepath.Join(h, ".local", "state")
	}
	return filepath.Join(base, "netcheck")
}

// ---------------------------------------------------------------- record

// runRec is one run: the v0.5 JSONL record, and the unit saveRun writes.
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
	// own interface: which MAC this host used on the network (rotation shows up per net)
	SelfIf      string `json:"self_if,omitempty"`
	SelfMAC     string `json:"self_mac,omitempty"`
	SelfPrivate bool   `json:"self_private,omitempty"`

	fp  netFP  // the network, for place (place.go)
	net string // its key in nets, as read back
}

// selfMAC: the default-route interface's MAC; when that is a tunnel without
// one, the DHCP (physical) interface's.
func selfMAC(ni *NetInfo) (ifc, mac string, private bool) {
	if ni == nil {
		return "", "", false
	}
	cands := []string{ni.GW4If, ni.GW6If}
	if ni.DHCP != nil {
		cands = append(cands, ni.DHCP.Iface)
	}
	for _, name := range cands {
		for _, i := range ni.Ifaces {
			if name != "" && i.Name == name && len(i.MAC) > 0 {
				return i.Name, i.MAC.String(), locallyAdministered(i.MAC)
			}
		}
	}
	return "", "", false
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

// bigDB is where the footer starts noting the database size. Nothing is pruned.
var bigDB int64 = 1 << 30

// saveRun records one run, its rows and its raw command outputs in one
// transaction. It returns the database path, or "" on failure; failures are
// reported on stderr and never fatal.
func saveRun(o *Opts, ni *NetInfo, rs []Result, v Verdict, dur time.Duration) string {
	p := dbPath()
	s, err := openHistory(p)
	if err != nil {
		fmt.Fprintln(os.Stderr, "netcheck: history:", err)
		return ""
	}
	defer s.Close()
	rec := runRec{TS: time.Now(), Version: version, OS: runtime.GOOS, NetID: netID(ni),
		DurMS: ms(dur), Exit: v.exit, Notes: v.notes, Results: rs}
	if ni != nil && ni.DHCP != nil {
		rec.Domain = ni.DHCP.Domain
	}
	rec.SelfIf, rec.SelfMAC, rec.SelfPrivate = selfMAC(ni)
	rec.fp = fingerprint(ni, rawNeighs(o.Raw))
	var raws []RawCmd
	if o.Raw != nil {
		raws = o.Raw.All()
	}
	if err := s.Exec(runStmts(rec, o.Profile, strings.Join(o.Phases, ","), raws)...); err != nil {
		fmt.Fprintln(os.Stderr, "netcheck: history:", err)
		return ""
	}
	if fi, err := os.Stat(p); err == nil && fi.Size() > bigDB {
		fmt.Fprintf(os.Stderr, "netcheck: history %s is %.1f GiB (nothing is pruned)\n", p, float64(fi.Size())/(1<<30))
	}
	return p
}

// curRun is the id of the run being inserted: batches run as one write
// transaction, so the newest id is ours.
const curRun = "(SELECT max(id) FROM runs)"

func runStmts(rec runRec, profile, phases string, raws []RawCmd) []store.Stmt {
	notes := rec.Notes
	if notes == nil {
		notes = []string{}
	}
	nj, _ := json.Marshal(notes)
	priv := 0
	if rec.SelfPrivate {
		priv = 1
	}
	netKey := ""
	if id := rec.fp.id(); strongID(id) { // weak IDs are never learned
		netKey = id
	}
	st := []store.Stmt{{SQL: `INSERT INTO runs(ts, version, os, netid, dhcp_domain, profile, phases, dur_ms, exit, notes,
		self_if, self_mac, self_private, net)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		Args: []any{rec.TS.Format(time.RFC3339Nano), clean(rec.Version), clean(rec.OS), clean(rec.NetID), clean(rec.Domain),
			clean(profile), clean(phases), rec.DurMS, rec.Exit, clean(string(nj)),
			clean(rec.SelfIf), clean(rec.SelfMAC), priv, clean(netKey)}}}
	if netKey != "" {
		st = append(st, learnStmts(rec.fp, rec.TS, 1)...)
	}
	for _, x := range rec.Results {
		st = append(st, store.Stmt{SQL: `INSERT INTO rows(run_id, section, kind, class, fam, name, target, status, ms, detail, cmd)
			VALUES(` + curRun + `, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			Args: []any{clean(x.Section), clean(x.Kind), clean(x.Class), clean(x.Fam), clean(x.Name), clean(x.Target),
				clean(string(x.Status)), x.MS, clean(x.Detail), clean(x.Cmd)}})
	}
	for _, r := range raws {
		out := clean(r.Out)
		sum := sha256.Sum256([]byte(out))
		sha := hex.EncodeToString(sum[:])
		st = append(st,
			store.Stmt{SQL: "INSERT OR IGNORE INTO raw(sha, out) VALUES(?, ?)", Args: []any{sha, out}},
			store.Stmt{SQL: "INSERT INTO run_raw(run_id, cmd, sha, ms, err) VALUES(" + curRun + ", ?, ?, ?, ?)",
				Args: []any{clean(r.Cmd), sha, r.MS, clean(r.Err)}})
	}
	return st
}

// clean makes text storable by either backend: valid UTF-8, no NUL.
func clean(s string) string {
	return strings.ReplaceAll(strings.ToValidUTF8(s, "�"), "\x00", "�")
}

// ---------------------------------------------------------------- schema

// migrations[i] takes the database from user_version i to i+1.
var migrations = [][]string{
	{ // 1: v0.6
		`CREATE TABLE IF NOT EXISTS runs(id INTEGER PRIMARY KEY, ts TEXT NOT NULL, version TEXT, os TEXT,
			netid TEXT, dhcp_domain TEXT, profile TEXT, phases TEXT, dur_ms REAL, exit INTEGER, notes TEXT)`,
		`CREATE INDEX IF NOT EXISTS runs_netid ON runs(netid)`,
		`CREATE TABLE IF NOT EXISTS rows(run_id INTEGER NOT NULL REFERENCES runs(id), section TEXT, kind TEXT,
			class TEXT, fam TEXT, name TEXT, target TEXT, status TEXT, ms REAL, detail TEXT, cmd TEXT)`,
		`CREATE INDEX IF NOT EXISTS rows_run ON rows(run_id)`,
		`CREATE TABLE IF NOT EXISTS raw(sha TEXT PRIMARY KEY, out TEXT NOT NULL) WITHOUT ROWID`,
		`CREATE TABLE IF NOT EXISTS run_raw(run_id INTEGER NOT NULL REFERENCES runs(id), cmd TEXT, sha TEXT,
			ms REAL, err TEXT)`,
		`CREATE INDEX IF NOT EXISTS run_raw_run ON run_raw(run_id)`,
	},
	{ // 2: v0.6.1 — own MAC per run
		`ALTER TABLE runs ADD COLUMN self_if TEXT`,
		`ALTER TABLE runs ADD COLUMN self_mac TEXT`,
		`ALTER TABLE runs ADD COLUMN self_private INTEGER`,
	},
	{ // 3: 0.5.15 — learned networks and their place names; afterMigration fills them
		`ALTER TABLE runs ADD COLUMN net TEXT`,
		`CREATE TABLE IF NOT EXISTS nets(key TEXT PRIMARY KEY, mac TEXT, gw TEXT, lan TEXT, dhcp TEXT, domain TEXT,
			place TEXT NOT NULL DEFAULT '', first TEXT, last TEXT, runs INTEGER NOT NULL DEFAULT 0,
			lat REAL, lon REAL, acc REAL, ssid TEXT)`,
		`CREATE TABLE IF NOT EXISTS net_devs(key TEXT NOT NULL, mac TEXT NOT NULL, n INTEGER, last TEXT,
			PRIMARY KEY(key, mac)) WITHOUT ROWID`,
	},
	{ // 4: 0.5.18 — one-off +tags on runs and networks
		`CREATE TABLE IF NOT EXISTS tags(ts TEXT NOT NULL, net TEXT, run_id INTEGER, tag TEXT NOT NULL)`,
	},
	{ // 5: 0.5.22 — every location attempt, and whether a network travels
		`CREATE TABLE IF NOT EXISTS fixes(ts TEXT NOT NULL, net TEXT, run_id INTEGER, tag TEXT,
			lat REAL, lon REAL, acc REAL, ssid TEXT, err TEXT)`,
		`ALTER TABLE nets ADD COLUMN metered INTEGER`,
		`ALTER TABLE nets ADD COLUMN moves INTEGER`,
	},
}

// afterMigration runs Go code once for a database that passed that version,
// when the schema is complete: the code is written against the newest one.
var afterMigration = map[int]func(store.Store) error{3: learnOldRuns}

// openHistory opens the database, creating it private (0600) if needed,
// migrates it, and imports a v0.5 runs.jsonl once.
func openHistory(path string) (store.Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	if f, err := os.OpenFile(path, os.O_CREATE|os.O_RDONLY, 0o600); err != nil {
		return nil, err
	} else {
		f.Close() // SQLite takes an empty file as a new database
	}
	s, err := store.Open(path)
	if err != nil {
		return nil, err
	}
	if err := migrate(s); err != nil {
		s.Close()
		return nil, err
	}
	if err := importOnce(s, logFile()); err != nil {
		fmt.Fprintln(os.Stderr, "netcheck: history: import:", err)
	}
	return s, nil
}

func migrate(s store.Store) error {
	rows, err := s.Query("PRAGMA user_version")
	if err != nil {
		return err
	}
	if len(rows) == 0 {
		return errors.New("PRAGMA user_version returned nothing")
	}
	from := int(rows[0].Int("user_version"))
	for v := from; v < len(migrations); v++ {
		var st []store.Stmt
		for _, q := range migrations[v] {
			st = append(st, store.Stmt{SQL: q})
		}
		st = append(st, store.Stmt{SQL: fmt.Sprintf("PRAGMA user_version = %d", v+1)})
		if err := s.Exec(st...); err != nil {
			return fmt.Errorf("migration %d: %w", v+1, err)
		}
	}
	for v := from; v < len(migrations); v++ {
		if f := afterMigration[v+1]; f != nil {
			if err := f(s); err != nil {
				return fmt.Errorf("after migration %d: %w", v+1, err)
			}
		}
	}
	return nil
}

// importOnce moves a v0.5 runs.jsonl into the database and renames it to
// runs.jsonl.imported. Renaming first makes the import happen once even if
// two runs race; a failed import puts the file back for the next try.
func importOnce(s store.Store, jsonl string) error {
	if _, err := os.Stat(jsonl); err != nil {
		return nil
	}
	busy := jsonl + ".importing"
	if err := os.Rename(jsonl, busy); err != nil {
		return nil // another process won
	}
	err := importJSONL(s, busy)
	if err != nil {
		os.Rename(busy, jsonl)
		return err
	}
	return os.Rename(busy, jsonl+".imported")
}

func importJSONL(s store.Store, path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	var st []store.Stmt
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<24)
	for sc.Scan() {
		var rr runRec
		if json.Unmarshal(sc.Bytes(), &rr) == nil { // bad lines are skipped, as v0.5 did
			rr.fp = netFP{MAC: macOf(rr.NetID), Domain: rr.Domain}
			st = append(st, runStmts(rr, "", "", nil)...)
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	if len(st) == 0 {
		return nil
	}
	return s.Exec(st...)
}

// ---------------------------------------------------------------- history

func runHistory(args []string) int { return historyCmd(os.Stdout, args) }

// historyRun is a run as history reads it back: the record, with only the
// DNS lookup rows the summaries need.
type historyRun struct {
	ID int64
	runRec
}

// openExisting opens the history for reading without creating anything when
// there is nothing to read.
func openExisting() (store.Store, error) {
	p := dbPath()
	_, errDB := os.Stat(p)
	_, errLog := os.Stat(logFile())
	if errDB != nil && errLog != nil {
		return nil, fmt.Errorf("no history yet (%s) — run with -log or NETCHECK_LOG=1", p)
	}
	return openHistory(p)
}

// loadRuns returns the last n runs (all if n <= 0), oldest first.
func loadRuns(s store.Store, n int) ([]historyRun, error) {
	q := "SELECT id, ts, netid, dhcp_domain, exit, notes, self_mac, self_private, net FROM runs ORDER BY id DESC"
	var args []any
	if n > 0 {
		q += " LIMIT ?"
		args = append(args, n)
	}
	rows, err := s.Query(q, args...)
	if err != nil {
		return nil, err
	}
	runs := make([]historyRun, len(rows))
	idx := map[int64]int{}
	for i, r := range rows {
		hr := historyRun{ID: r.Int("id")}
		hr.TS, _ = time.Parse(time.RFC3339Nano, r.Str("ts"))
		hr.NetID, hr.Domain, hr.Exit = r.Str("netid"), r.Str("dhcp_domain"), int(r.Int("exit"))
		_ = json.Unmarshal([]byte(r.Str("notes")), &hr.Notes)
		for i, n := range hr.Notes { // JSON escapes hide control characters until it's decoded
			hr.Notes[i] = termsafe.Line(n)
		}
		hr.SelfMAC, hr.SelfPrivate = r.Str("self_mac"), r.Int("self_private") == 1
		hr.net = r.RawUnsafeToPrint("net")
		j := len(rows) - 1 - i
		runs[j], idx[hr.ID] = hr, j
	}
	if len(runs) == 0 {
		return runs, nil
	}
	rows, err = s.Query(`SELECT run_id, class, status, ms FROM rows
		WHERE section = 'dns' AND kind = 'lookup' AND run_id >= ?`, runs[0].ID)
	if err != nil {
		return nil, err
	}
	for _, r := range rows {
		if j, ok := idx[r.Int("run_id")]; ok {
			runs[j].Results = append(runs[j].Results, Result{Section: "dns", Kind: "lookup",
				Class: r.Str("class"), Status: Status(r.Str("status")), MS: r.Float("ms")})
		}
	}
	return runs, nil
}

func historyCmd(w io.Writer, args []string) int {
	if len(args) > 0 && args[0] == "diff" {
		return historyDiff(w, args[1:])
	}
	fs := flag.NewFlagSet("history", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	n := fs.Int("n", 15, "recent runs to show")
	byNet := fs.Bool("by-net", false, "aggregate per network (gateway MAC)")
	if err := fs.Parse(args); err != nil {
		return 3
	}
	s, err := openExisting()
	if err != nil {
		fmt.Fprintln(os.Stderr, "netcheck:", err)
		return 1
	}
	defer s.Close()
	limit := *n
	if *byNet {
		limit = 0
	}
	recs, err := loadRuns(s, limit)
	if err != nil {
		fmt.Fprintln(os.Stderr, "netcheck: history:", err)
		return 1
	}
	if *byNet {
		type agg struct {
			id        string
			runs, bad int
			last      time.Time
			dns       map[string][]float64
			dom       string
			own       []string // distinct own MACs, first-seen order; * = private
			net       string   // key in nets, for its place
		}
		m := map[string]*agg{}
		var order []*agg
		for _, rr := range recs {
			a := m[rr.NetID]
			if a == nil {
				a = &agg{id: rr.NetID, dns: map[string][]float64{}}
				m[rr.NetID] = a
				order = append(order, a)
			}
			a.runs++
			if rr.Exit >= 2 {
				a.bad++
			}
			a.last, a.dom = rr.TS, rr.Domain
			if rr.net != "" {
				a.net = rr.net
			}
			for c, v := range dnsMS(rr.Results) {
				a.dns[c] = append(a.dns[c], v)
			}
			if rr.SelfMAC != "" {
				m := rr.SelfMAC
				if rr.SelfPrivate {
					m += "*"
				}
				if !slices.Contains(a.own, m) {
					a.own = append(a.own, m)
				}
			}
		}
		sort.SliceStable(order, func(i, j int) bool { return order[i].last.After(order[j].last) })
		names := placeNames(s)
		fmt.Fprintf(w, "%-20s %-10s %5s %6s  %-16s %s\n", "net", "domain", "runs", "broken", "last", "median dns ms")
		for _, a := range order {
			own := ""
			if len(a.own) > 0 {
				sort.Strings(a.own)
				own = "  own " + strings.Join(a.own, " ")
			}
			if p := names[a.net]; p != "" {
				own += "  place " + p
			}
			fmt.Fprintf(w, "%-20s %-10s %5d %5.0f%%  %-16s %s%s\n", trunc(a.id, 20), trunc(orDash(a.dom), 10), a.runs,
				100*float64(a.bad)/float64(a.runs), a.last.Format("2006-01-02 15:04"), medians(a.dns), own)
		}
		return 0
	}
	runTags := map[int64]string{}
	if rows, err := s.Query("SELECT run_id, tag FROM tags WHERE run_id IS NOT NULL ORDER BY rowid"); err == nil {
		for _, r := range rows {
			runTags[r.Int("run_id")] += "  +" + r.Str("tag")
		}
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
		fmt.Fprintf(w, "%s  %-18s exit %d  %-40s %s%s\n", rr.TS.Format("01-02 15:04"), trunc(rr.NetID, 18),
			rr.Exit, trunc(note, 40), medians(dm), runTags[rr.ID])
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
