package app

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mcint/netcheck/internal/store"
)

// isolate points every history path at a fresh temp dir: never the real state dir.
func isolate(t *testing.T) (state, db string) {
	t.Helper()
	state = t.TempDir()
	t.Setenv("XDG_STATE_HOME", state)
	t.Setenv("NETCHECK_LOG_FILE", "")
	t.Setenv("NETCHECK_DB", "")
	return state, filepath.Join(state, "netcheck", "history.db")
}

func TestDBPath(t *testing.T) {
	state, db := isolate(t)
	if got := dbPath(); got != db {
		t.Errorf("XDG: %s, want %s", got, db)
	}
	t.Setenv("NETCHECK_DB", filepath.Join(state, "x.db"))
	if got := dbPath(); got != filepath.Join(state, "x.db") {
		t.Errorf("NETCHECK_DB: %s", got)
	}
	t.Setenv("NETCHECK_DB", "")
	t.Setenv("XDG_STATE_HOME", "")
	h, _ := os.UserHomeDir()
	if got := dbPath(); got != filepath.Join(h, ".local", "state", "netcheck", "history.db") {
		t.Errorf("home: %s", got)
	}
}

// sampleJSONL is three v0.5 runs.jsonl records on two networks.
const sampleJSONL = `{"ts":"2026-12-01T10:00:00Z","version":"0.5.0","os":"darwin","netid":"aa:bb:cc:00:00:01","dhcp_domain":"home.lan","dur_ms":812.5,"exit":0,"notes":["all good"],"results":[{"section":"dns","kind":"lookup","class":"system","name":"example.com","status":"ok","ms":12.3,"detail":"93.184.215.14"},{"section":"dns","kind":"lookup","class":"public","name":"example.com","target":"9.9.9.9","status":"ok","ms":20.4}]}
not json, skipped like v0.5 did
{"ts":"2026-12-01T11:30:00Z","version":"0.5.0","os":"darwin","netid":"aa:bb:cc:00:00:01","dhcp_domain":"home.lan","dur_ms":901,"exit":2,"notes":["public DNS works, system resolver doesn't — OS resolver/stub/VPN DNS config (netcheck info -v)"],"results":[{"section":"dns","kind":"lookup","class":"system","name":"example.com","status":"fail","detail":"timeout"},{"section":"dns","kind":"lookup","class":"public","name":"example.com","target":"9.9.9.9","status":"ok","ms":30}]}
{"ts":"2026-12-02T09:15:00Z","version":"0.5.0","os":"darwin","netid":"gw:10.0.0.1","dur_ms":500,"exit":1,"notes":["system resolver slow"],"results":[{"section":"dns","kind":"lookup","class":"system","name":"example.com","status":"warn","ms":350},{"section":"reach","kind":"tcp","class":"internet","fam":"4","name":"1.1.1.1:443","status":"ok","ms":9}]}
`

func writeSample(t *testing.T, state string) string {
	t.Helper()
	p := filepath.Join(state, "netcheck", "runs.jsonl")
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(sampleJSONL), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func count(t *testing.T, s store.Store, table string) int64 {
	t.Helper()
	rows, err := s.Query("SELECT count(*) AS n FROM " + table)
	if err != nil {
		t.Fatal(err)
	}
	return store.Int(rows[0]["n"])
}

func TestImportJSONLOnce(t *testing.T) {
	state, db := isolate(t)
	jsonl := writeSample(t, state)
	s, err := openHistory(db)
	if err != nil {
		t.Fatal(err)
	}
	if n := count(t, s, "runs"); n != 3 {
		t.Errorf("runs: %d, want 3", n)
	}
	if n := count(t, s, "rows"); n != 6 {
		t.Errorf("rows: %d, want 6", n)
	}
	s.Close()
	if _, err := os.Stat(jsonl); !os.IsNotExist(err) {
		t.Errorf("runs.jsonl still there: %v", err)
	}
	if _, err := os.Stat(jsonl + ".imported"); err != nil {
		t.Errorf("no runs.jsonl.imported: %v", err)
	}
	// a second open never imports again
	s, err = openHistory(db)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if n := count(t, s, "runs"); n != 3 {
		t.Errorf("after reopen runs: %d, want 3", n)
	}
	rows, _ := s.Query("SELECT netid, dhcp_domain, exit, notes, dur_ms FROM runs ORDER BY id LIMIT 1")
	r := rows[0]
	if store.Str(r["netid"]) != "aa:bb:cc:00:00:01" || store.Str(r["dhcp_domain"]) != "home.lan" ||
		store.Int(r["exit"]) != 0 || store.Str(r["notes"]) != `["all good"]` || store.Float(r["dur_ms"]) != 812.5 {
		t.Errorf("first run: %v", r)
	}
	if fi, err := os.Stat(db); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("db mode: %v %v", fi.Mode(), err)
	}
}

func TestMigrateIdempotent(t *testing.T) {
	_, db := isolate(t)
	for i := 0; i < 2; i++ {
		s, err := openHistory(db)
		if err != nil {
			t.Fatal(err)
		}
		rows, _ := s.Query("PRAGMA user_version")
		if v := store.Int(rows[0]["user_version"]); v != int64(len(migrations)) {
			t.Errorf("open %d: user_version %d, want %d", i, v, len(migrations))
		}
		s.Close()
	}
}

func sampleOpts(raw ...RawCmd) *Opts {
	o := &Opts{Profile: "quick", Phases: []string{"reach", "dns"}, Raw: &rawLog{}}
	for _, r := range raw {
		o.Raw.add(r)
	}
	return o
}

func TestSaveRunDedupesRaw(t *testing.T) {
	_, db := isolate(t)
	ni := &NetInfo{GWMAC: "aa:bb:cc:00:00:02", DHCP: &DHCP{Domain: "cafe"}}
	rs := []Result{
		{Section: "reach", Kind: "tcp", Class: "internet", Fam: "4", Name: "1.1.1.1:443", Status: OK, MS: 9.5},
		{Section: "dns", Kind: "lookup", Class: "system", Name: "it's \"hostile\"\n.shell x", Status: Warn, MS: 300, Detail: "slow", Cmd: "dig example.com"},
	}
	v := Verdict{exit: 1, notes: []string{"system resolver slow"}}
	route := RawCmd{Cmd: "route -n get default", Out: "gateway: 10.0.0.1\n", MS: 3}
	arp1 := RawCmd{Cmd: "arp -an", Out: "? (10.0.0.1) at aa:bb\n", MS: 4}
	arp2 := RawCmd{Cmd: "arp -an", Out: "? (10.0.0.1) at aa:bb\n? (10.0.0.9) at cc:dd\n", MS: 4, Err: "exit status 1"}

	if p := saveRun(sampleOpts(route, arp1), ni, rs, v, 812*time.Millisecond); p != db {
		t.Fatalf("saveRun = %q, want %q", p, db)
	}
	if p := saveRun(sampleOpts(route, arp2), ni, rs, v, 700*time.Millisecond); p != db {
		t.Fatalf("second saveRun = %q", p)
	}
	s, err := openHistory(db)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for table, want := range map[string]int64{"runs": 2, "rows": 4, "raw": 3, "run_raw": 4} {
		if n := count(t, s, table); n != want {
			t.Errorf("%s: %d, want %d", table, n, want)
		}
	}
	rows, _ := s.Query("SELECT profile, phases, netid, dhcp_domain, exit FROM runs ORDER BY id DESC LIMIT 1")
	if r := rows[0]; store.Str(r["profile"]) != "quick" || store.Str(r["phases"]) != "reach,dns" ||
		store.Str(r["netid"]) != "aa:bb:cc:00:00:02" || store.Str(r["dhcp_domain"]) != "cafe" || store.Int(r["exit"]) != 1 {
		t.Errorf("run: %v", r)
	}
	rows, _ = s.Query("SELECT name FROM rows WHERE section = 'dns' LIMIT 1")
	if store.Str(rows[0]["name"]) != rs[1].Name {
		t.Errorf("hostile name: %q", rows[0]["name"])
	}
	rows, _ = s.Query("SELECT r.err FROM run_raw r WHERE r.run_id = (SELECT max(id) FROM runs) AND r.cmd = 'arp -an'")
	if store.Str(rows[0]["err"]) != "exit status 1" {
		t.Errorf("err: %v", rows)
	}
}

func TestSaveRunFailureIsNotFatal(t *testing.T) {
	state, _ := isolate(t)
	blocker := filepath.Join(state, "file")
	os.WriteFile(blocker, nil, 0o600)
	t.Setenv("NETCHECK_DB", filepath.Join(blocker, "h.db")) // parent is a file
	if p := saveRun(sampleOpts(), nil, nil, Verdict{}, 0); p != "" {
		t.Errorf("want \"\", got %q", p)
	}
}

func historyOut(t *testing.T, args ...string) (string, int) {
	t.Helper()
	var b bytes.Buffer
	code := historyCmd(&b, args)
	return b.String(), code
}

func TestHistoryList(t *testing.T) {
	state, _ := isolate(t)
	writeSample(t, state)
	got, code := historyOut(t)
	want := strings.Join([]string{
		"12-01 10:00  aa:bb:cc:00:00:01  exit 0  all good                                 system 12  public 20",
		"12-01 11:30  aa:bb:cc:00:00:01  exit 2  public DNS works, system resolver doesn… public 30",
		"12-02 09:15  gw:10.0.0.1        exit 1  system resolver slow                     system 350",
		""}, "\n")
	if code != 0 || got != want {
		t.Errorf("history (exit %d):\n%s\nwant:\n%s", code, got, want)
	}
	got, _ = historyOut(t, "-n", "1")
	if !strings.HasPrefix(got, "12-02 09:15") || strings.Count(got, "\n") != 1 {
		t.Errorf("-n 1:\n%s", got)
	}
}

func TestHistoryByNet(t *testing.T) {
	state, _ := isolate(t)
	writeSample(t, state)
	got, code := historyOut(t, "-by-net")
	want := strings.Join([]string{
		"net                  domain      runs broken  last             median dns ms",
		"gw:10.0.0.1          -              1     0%  2026-12-02 09:15 system 350",
		"aa:bb:cc:00:00:01    home.lan       2    50%  2026-12-01 11:30 system 12  public 30",
		""}, "\n")
	if code != 0 || got != want {
		t.Errorf("history -by-net (exit %d):\n%s\nwant:\n%s", code, got, want)
	}
}

func TestHistoryEmpty(t *testing.T) {
	_, db := isolate(t)
	if _, code := historyOut(t); code != 1 {
		t.Errorf("exit %d, want 1", code)
	}
	if _, err := os.Stat(db); !os.IsNotExist(err) {
		t.Errorf("history must not create a db: %v", err)
	}
}

func TestHistoryDiff(t *testing.T) {
	isolate(t)
	ni := &NetInfo{GWMAC: "aa:bb:cc:00:00:02"}
	r1 := []Result{
		{Section: "reach", Kind: "tcp", Class: "internet", Fam: "4", Name: "1.1.1.1:443", Status: OK, MS: 9.5},
		{Section: "dns", Kind: "lookup", Class: "system", Name: "example.com", Status: OK, MS: 12, Detail: "93.184.215.14"},
		{Section: "dns", Kind: "lookup", Class: "lan", Name: "example.com", Target: "10.0.0.1", Status: OK, MS: 5},
		{Section: "net", Kind: "route", Name: "default", Status: Info, Detail: "10.0.0.1 en0"},
	}
	r2 := []Result{
		{Section: "reach", Kind: "tcp", Class: "internet", Fam: "4", Name: "1.1.1.1:443", Status: OK, MS: 31}, // ms jitter only
		{Section: "dns", Kind: "lookup", Class: "system", Name: "example.com", Status: Fail, MS: 2000, Detail: "timeout"},
		{Section: "dns", Kind: "lookup", Class: "public", Name: "example.com", Target: "9.9.9.9", Status: OK, MS: 20, Detail: "93.184.215.14"},
		{Section: "net", Kind: "route", Name: "default", Status: Info, Detail: "10.0.0.1 en0"},
	}
	route := RawCmd{Cmd: "netstat -rn", Out: "default 10.0.0.1 en0\n", MS: 3}
	arp1 := RawCmd{Cmd: "arp -an", Out: "? (10.0.0.1) at aa:bb\n? (10.0.0.7) at 11:22\n", MS: 4}
	arp2 := RawCmd{Cmd: "arp -an", Out: "? (10.0.0.1) at aa:bb\n? (10.0.0.9) at cc:dd\n", MS: 4}
	scutil := RawCmd{Cmd: "scutil --dns", Out: "resolver #1\n", MS: 2}
	saveRun(sampleOpts(route, arp1, scutil), ni, r1, Verdict{notes: []string{"all good"}}, time.Second)
	saveRun(sampleOpts(route, arp2), ni, r2, Verdict{exit: 2, notes: []string{"dns"}}, time.Second)

	got, code := historyOut(t, "diff")
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, got)
	}
	head, body, _ := strings.Cut(got, "\n")
	if !strings.HasPrefix(head, "run 1 (") || !strings.Contains(head, ") → run 2 (") {
		t.Errorf("header: %q", head)
	}
	// unchanged phases (reach: ms jitter only; net) are omitted
	want := `── dns
  ~ lookup system example.com: ok → fail; detail "93.184.215.14" → "timeout"
  - lookup lan example.com @10.0.0.1: ok
  + lookup public example.com @9.9.9.9: ok 93.184.215.14
── raw
--- arp -an (run 1)
+++ arp -an (run 2)
@@ -1,2 +1,2 @@
 ? (10.0.0.1) at aa:bb
-? (10.0.0.7) at 11:22
+? (10.0.0.9) at cc:dd
--- scutil --dns (run 1)
+++ scutil --dns (run 2)
@@ -1,1 +0,0 @@
-resolver #1
`
	if body != want {
		t.Errorf("diff body:\n%s\nwant:\n%s", body, want)
	}

	// explicit ids and negative offsets name the same pair
	for _, args := range [][]string{{"diff", "1", "2"}, {"diff", "-2", "-1"}, {"diff", "-2"}, {"diff", "1"}} {
		if g, _ := historyOut(t, args...); g != got {
			t.Errorf("%v differs:\n%s", args, g)
		}
	}
	// reversed order swaps the signs
	rev, _ := historyOut(t, "diff", "2", "1")
	if !strings.Contains(rev, "  + lookup lan example.com @10.0.0.1: ok\n") {
		t.Errorf("reversed:\n%s", rev)
	}
	for _, bad := range [][]string{{"diff", "0"}, {"diff", "x"}, {"diff", "9"}, {"diff", "-9"}, {"diff", "1", "2", "3"}} {
		if _, code := historyOut(t, bad...); code == 0 {
			t.Errorf("%v: want non-zero exit", bad)
		}
	}
}

// BenchmarkSaveRun: one realistic run (40 rows, 12 raw outputs, 200 KB) per op,
// open + migrate check + one batch, as check() pays it. Compare backends with
// go test -bench SaveRun [-tags modernc].
func BenchmarkSaveRun(b *testing.B) {
	state := b.TempDir()
	b.Setenv("XDG_STATE_HOME", state)
	b.Setenv("NETCHECK_LOG_FILE", "")
	b.Setenv("NETCHECK_DB", "")
	var rs []Result
	for i := 0; i < 40; i++ {
		rs = append(rs, Result{Section: "dns", Kind: "lookup", Class: "system", Name: fmt.Sprintf("host%d.example.com", i),
			Status: OK, MS: float64(i), Detail: "93.184.215.14"})
	}
	var raws []RawCmd
	for i := 0; i < 12; i++ {
		raws = append(raws, RawCmd{Cmd: fmt.Sprintf("cmd %d", i), Out: strings.Repeat(fmt.Sprintf("line %d of output\n", i), 1000), MS: 3})
	}
	ni := &NetInfo{GWMAC: "aa:bb:cc:00:00:02"}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		raws[0].Out = fmt.Sprintf("changes every run %d\n", i) // one new blob per run, the rest dedupe
		if saveRun(sampleOpts(raws...), ni, rs, Verdict{}, time.Second) == "" {
			b.Fatal("saveRun failed")
		}
	}
}

func TestHistoryDiffSameRun(t *testing.T) {
	isolate(t)
	saveRun(sampleOpts(), nil, []Result{{Section: "dns", Kind: "lookup", Name: "x", Status: OK}}, Verdict{}, 0)
	got, code := historyOut(t, "diff", "1", "1")
	if code != 0 || !strings.HasSuffix(got, "no row changes\nno raw changes\n") {
		t.Errorf("exit %d:\n%s", code, got)
	}
}

// Stored text came from the network (PTR names, DHCP domains, command output):
// nothing history prints may carry a live escape sequence.
func TestHistoryEscapesStoredText(t *testing.T) {
	isolate(t)
	evil := "x\x1b]0;pwned\x07\u009b2J"
	ni := &NetInfo{GW4: evil, DHCP: &DHCP{Domain: "\x1b[2J"}}
	r1 := []Result{{Section: "arp", Kind: "neigh", Name: "gone" + evil, Status: Info, Detail: evil},
		{Section: "arp", Kind: "gateway", Name: "same" + evil, Status: Info, Detail: "a"}}
	r2 := []Result{{Section: "arp", Kind: "gateway", Name: "same" + evil, Status: Info, Detail: evil}}
	saveRun(sampleOpts(RawCmd{Cmd: "dns-sd", Out: "one\n"}), ni, r1, Verdict{notes: []string{evil}}, 0)
	saveRun(sampleOpts(RawCmd{Cmd: "dns-sd", Out: evil + "\ntwo\n"}), ni, r2, Verdict{notes: []string{evil}}, 0)
	for _, args := range [][]string{{"diff"}, {}, {"-by-net"}} {
		got, code := historyOut(t, args...)
		if code != 0 || got == "" {
			t.Fatalf("%v: exit %d %q", args, code, got)
		}
		if strings.ContainsAny(got, "\x1b\x07\u009b") {
			t.Errorf("history %v printed a control character:\n%q", args, got)
		}
	}
}
