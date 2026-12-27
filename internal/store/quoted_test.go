//go:build !modernc

package store

import (
	"reflect"
	"testing"
)

func TestParseQuoted(t *testing.T) {
	in := "'s,x','i','f','n','b','big'\n'a\x1bb\\c\a\r\n\x7fit''s, é',1,2.5,NULL,X'00ff',1.0e+300\n'',-3,-0.5,NULL,X'',9223372036854775807\n"
	got, err := parseQuoted([]byte(in))
	want := []Row{
		{map[string]any{"s,x": "a\x1bb\\c\a\r\n\x7fit's, é", "i": int64(1), "f": 2.5, "n": nil, "b": "\x00\xff", "big": 1e300}},
		{map[string]any{"s,x": "", "i": int64(-3), "f": -0.5, "n": nil, "b": "", "big": int64(9223372036854775807)}},
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("err %v\n got %#v\nwant %#v", err, got, want)
	}
	if got, err := parseQuoted(nil); err != nil || got == nil || len(got) != 0 {
		t.Errorf("no output: %v %v", got, err)
	}
	for _, bad := range []string{"'a'\n'open", "'a'\n1,2\n", "'a'\nwat\n", "'a'\nX'0'\n", "a\n1\n", "'a'\n1", "'a'\n1,"} {
		if r, err := parseQuoted([]byte(bad)); err == nil {
			t.Errorf("%q parsed as %#v", bad, r)
		}
	}
}

// Both output modes must give the same rows, whichever this sqlite3 needs.
func TestQuotedModeMatchesJSON(t *testing.T) {
	s := tempStore(t).(*cliStore)
	q := &cliStore{bin: s.bin, path: s.path, args: s.args, quoted: true}
	const sql = "SELECT ? AS s, 7 AS i, 1.5 AS f, NULL AS n UNION ALL SELECT 'it''s', -1, 2.0, 'x'"
	a, err := s.Query(sql, "plain")
	if err != nil {
		t.Fatal(err)
	}
	b, err := q.Query(sql, "plain")
	if err != nil || !reflect.DeepEqual(a, b) {
		t.Fatalf("err %v\n json %#v\nquote %#v", err, a, b)
	}
	// Control characters only where -quote is really used: 3.50 and later wrap
	// them in unistr(…), and their -json is sound.
	if !cliQuot {
		return
	}
	for _, h := range hostile {
		r, err := q.Query("SELECT ? AS s", h)
		if err != nil || len(r) != 1 || r[0].RawUnsafeToPrint("s") != h {
			t.Errorf("%q: %#v %v", h, r, err)
		}
	}
}
