package store

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The shared backend suite: it runs against whichever backend the build picks
// (sqlite3 CLI by default, modernc under -tags modernc), so both must agree.

func tempStore(t *testing.T) Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatalf("openStore (%s): %v", storeBackend, err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// hostile strings: each must round-trip byte-for-byte and never execute.
var hostile = []string{
	"",
	"plain",
	"it's",
	"''",
	"'); DROP TABLE t; --",
	"x' OR '1'='1",
	"\"double\" `back` [bracket]",
	"line1\nline2\r\nline3",
	"\n.shell echo pwned\n",
	"\n.output /tmp/netcheck-pwned\n",
	"; .tables ;",
	"a ? b ?? c",
	"$1 :name @x ?1",
	"back\\slash \\' \\n",
	"tab\tend",
	"unicode é ✓ 日本 🙂",
	"-- comment",
	"/* open comment",
	"X'00'",
	"  ",
	"bell\a esc\x1b[31m del\x7f cr\r",
}

func TestStoreHostileStrings(t *testing.T) {
	s := tempStore(t)
	if err := s.Exec(Stmt{SQL: "CREATE TABLE t(i INTEGER, s TEXT)"}); err != nil {
		t.Fatal(err)
	}
	var batch []Stmt
	for i, h := range hostile {
		batch = append(batch, Stmt{"INSERT INTO t(i, s) VALUES(?, ?)", []any{i, h}})
	}
	if err := s.Exec(batch...); err != nil {
		t.Fatal(err)
	}
	for i, h := range hostile {
		got, err := s.Query("SELECT s FROM t WHERE i = ?", i)
		if err != nil {
			t.Fatalf("%q: %v", h, err)
		}
		if len(got) != 1 || got[0].RawUnsafeToPrint("s") != h {
			t.Errorf("round-trip %q: got %#v", h, got)
		}
		// and as a bound WHERE value, a hostile string matches only itself
		got, err = s.Query("SELECT count(*) AS n FROM t WHERE s = ?", h)
		if err != nil {
			t.Fatalf("%q: %v", h, err)
		}
		if got[0].Int("n") != 1 {
			t.Errorf("WHERE s = %q matched %v rows", h, got[0].Str("n"))
		}
	}
	got, err := s.Query("SELECT count(*) AS n FROM t")
	if err != nil || got[0].Int("n") != int64(len(hostile)) {
		t.Fatalf("table damaged: %v %v", got, err)
	}
}

func TestStoreTypes(t *testing.T) {
	s := tempStore(t)
	if err := s.Exec(
		Stmt{SQL: "CREATE TABLE t(k TEXT, v)"},
		Stmt{"INSERT INTO t VALUES('int', ?), ('neg', ?), ('big', ?), ('float', ?), ('nil', ?), ('blob', ?), ('i32', ?)",
			[]any{42, int64(-7), int64(1) << 53, 2.5, nil, []byte{0, 1, 0xfe, 0xff}, int32(9)}},
	); err != nil {
		t.Fatal(err)
	}
	rows, err := s.Query("SELECT k, typeof(v) AS ty, CASE WHEN typeof(v) = 'blob' THEN hex(v) ELSE v END AS v FROM t")
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]Row{}
	for _, r := range rows {
		m[r.Str("k")] = r
	}
	check := func(k, ty string, want any) {
		t.Helper()
		r := m[k]
		if r.Str("ty") != ty {
			t.Errorf("%s: typeof %v, want %s", k, r.Str("ty"), ty)
		}
		switch w := want.(type) {
		case int64:
			if r.Int("v") != w {
				t.Errorf("%s: %v, want %d", k, r.Str("v"), w)
			}
		case float64:
			if r.Float("v") != w {
				t.Errorf("%s: %v, want %v", k, r.Str("v"), w)
			}
		case string:
			if r.RawUnsafeToPrint("v") != w {
				t.Errorf("%s: %v, want %q", k, r.Str("v"), w)
			}
		case nil:
			if !r.Null("v") {
				t.Errorf("%s: %#v, want nil", k, r.Str("v"))
			}
		}
	}
	check("int", "integer", int64(42))
	check("neg", "integer", int64(-7))
	check("big", "integer", int64(1)<<53)
	check("float", "real", 2.5)
	check("nil", "null", nil)
	check("blob", "blob", "0001FEFF")
	check("i32", "integer", int64(9))
}

func TestStoreBindErrors(t *testing.T) {
	s := tempStore(t)
	if err := s.Exec(Stmt{SQL: "CREATE TABLE t(a)"}); err != nil {
		t.Fatal(err)
	}
	for name, st := range map[string]Stmt{
		"unsupported type": {"INSERT INTO t VALUES(?)", []any{struct{}{}}},
		"too few args":     {"INSERT INTO t VALUES(?, ?)", []any{1}},
		"too many args":    {"INSERT INTO t VALUES(?)", []any{1, 2}},
		"bad sql":          {SQL: "INSERT INTO nope VALUES(1)"},
	} {
		if err := s.Exec(st); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
	rows, _ := s.Query("SELECT count(*) AS n FROM t")
	if rows[0].Int("n") != 0 {
		t.Errorf("failed Exec wrote rows: %v", rows)
	}
}

// A batch is one transaction: a failing statement leaves nothing behind.
func TestStoreBatchAtomic(t *testing.T) {
	s := tempStore(t)
	if err := s.Exec(Stmt{SQL: "CREATE TABLE t(a INTEGER PRIMARY KEY)"}); err != nil {
		t.Fatal(err)
	}
	err := s.Exec(
		Stmt{"INSERT INTO t VALUES(?)", []any{1}},
		Stmt{"INSERT INTO t VALUES(?)", []any{2}},
		Stmt{"INSERT INTO t VALUES(?)", []any{1}}, // PK clash
	)
	if err == nil {
		t.Fatal("want constraint error")
	}
	rows, err := s.Query("SELECT count(*) AS n FROM t")
	if err != nil || rows[0].Int("n") != 0 {
		t.Fatalf("partial batch committed: %v %v", rows, err)
	}
}

// Empty results are an empty slice, not an error (sqlite3 -json prints nothing).
func TestStoreEmptyQuery(t *testing.T) {
	s := tempStore(t)
	if err := s.Exec(Stmt{SQL: "CREATE TABLE t(a)"}); err != nil {
		t.Fatal(err)
	}
	rows, err := s.Query("SELECT a FROM t WHERE a = ?", "x")
	if err != nil || len(rows) != 0 {
		t.Fatalf("got %v, %v", rows, err)
	}
}

// The ? scanner must skip question marks inside SQL literals and identifiers.
func TestStoreQuestionMarkInLiteral(t *testing.T) {
	s := tempStore(t)
	rows, err := s.Query(`SELECT '?' AS "a?", ? AS b`, "it's?")
	if err != nil {
		t.Fatal(err)
	}
	if rows[0].Str("a?") != "?" || rows[0].Str("b") != "it's?" {
		t.Fatalf("got %v", rows)
	}
}

func TestStoreErrorMentionsSQL(t *testing.T) {
	s := tempStore(t)
	_, err := s.Query("SELECT * FROM missing_table")
	if err == nil || !strings.Contains(err.Error(), "missing_table") {
		t.Fatalf("want error naming the table, got %v", err)
	}
}

// bindLiterals is the shared value contract; the CLI backend also uses its text.
func TestBindLiterals(t *testing.T) {
	for _, c := range []struct {
		sql  string
		args []any
		want string
	}{
		{"? ? ?", []any{nil, 1, -2.5}, "NULL 1 -2.5"},
		{"?", []any{"it's"}, "'it''s'"},
		{"?", []any{"'); DROP TABLE t; --"}, "'''); DROP TABLE t; --'"},
		{"?", []any{[]byte{0xde, 0xad}}, "X'dead'"},
		{"?", []any{uint8(7)}, "7"},
		{"?", []any{1e21}, "1e+21"},
		{"'?' \"?\" ? `?` [?]", []any{"x"}, "'?' \"?\" 'x' `?` [?]"},
		{"'it''s ?' ?", []any{1}, "'it''s ?' 1"},
		{"? -- ?\n?", []any{1, 2}, "1 -- ?\n2"},
		{"? /* ? */ ?", []any{1, 2}, "1 /* ? */ 2"},
		{"?", []any{"a?b"}, "'a?b'"}, // substituted text is never rescanned
		{"?", []any{"a\r\nb"}, "CAST(X'610d0a62' AS TEXT)"},
		{"?", []any{"a\nb\tc"}, "'a\nb\tc'"},
	} {
		got, err := bindLiterals(c.sql, c.args)
		if err != nil || got != c.want {
			t.Errorf("bind(%q, %v) = %q, %v; want %q", c.sql, c.args, got, err, c.want)
		}
	}
	for name, c := range map[string]struct {
		sql  string
		args []any
	}{
		"NUL in text":  {"?", []any{"a\x00b"}},
		"NaN":          {"?", []any{math.NaN()}},
		"Inf":          {"?", []any{math.Inf(1)}},
		"struct":       {"?", []any{struct{}{}}},
		"bool":         {"?", []any{true}},
		"too few":      {"? ?", []any{1}},
		"too many":     {"?", []any{1, 2}},
		"numbered ?1":  {"?1", []any{1}},
		"named :x":     {":x", []any{1}},
		"unterminated": {"'?", []any{1}},
	} {
		if _, err := bindLiterals(c.sql, c.args); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
}

// Erased values must leave the file, not just the table.
func TestStoreErasesForReal(t *testing.T) {
	p := filepath.Join(t.TempDir(), "x.db")
	s, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Exec(Stmt{SQL: "CREATE TABLE f(v TEXT)"}, Stmt{"INSERT INTO f VALUES(?)", []any{"SECRETSPOT"}}); err != nil {
		t.Fatal(err)
	}
	if err := s.Exec(Stmt{SQL: "DELETE FROM f"}); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if b, err := os.ReadFile(p); err != nil || strings.Contains(string(b), "SECRETSPOT") {
		t.Errorf("erased value still in the file (err %v)", err)
	}
}

// Text is stored as it came and read back safe: only the raw accessor, which
// says so, returns the control characters.
func TestRowReadsAreSafe(t *testing.T) {
	s := tempStore(t)
	evil := "a\x1b]0;pwned\x07\u009b2J\nb"
	rows, err := s.Query("SELECT ? AS v", evil)
	if err != nil || len(rows) != 1 {
		t.Fatal(rows, err)
	}
	r := rows[0]
	if r.RawUnsafeToPrint("v") != evil {
		t.Errorf("stored text changed: %q", r.RawUnsafeToPrint("v"))
	}
	for name, got := range map[string]string{"Str": r.Str("v"), "Lines": strings.ReplaceAll(r.Lines("v"), "\n", ""),
		"%v": fmt.Sprintf("%v", r), "%+v": fmt.Sprintf("%+v", rows), "%#v": fmt.Sprintf("%#v", r), "%s": fmt.Sprintf("%s", r)} {
		if strings.ContainsAny(got, "\x1b\x07\u009b\n") || !strings.Contains(got, "pwned") {
			t.Errorf("%s: %q", name, got)
		}
	}
	if r.Lines("v") == r.Str("v") || !strings.Contains(r.Lines("v"), "\nb") {
		t.Errorf("Lines must keep line breaks: %q", r.Lines("v"))
	}
}
