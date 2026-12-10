//go:build !modernc

package main

import (
	"math"
	"strings"
	"testing"
)

func TestSqliteVersion(t *testing.T) {
	for _, c := range []struct {
		in      string
		want    [3]int
		wantErr string
	}{
		{"3.43.2 2023-10-10 13:08:14 1b37c1…aapl (64-bit)", [3]int{3, 43, 2}, ""},
		{"3.33.0 2020-08-14", [3]int{3, 33, 0}, ""},
		{"3.32.3 2020-06-18", [3]int{3, 32, 3}, "too old"},
		{"3.7.17 2013-05-20", [3]int{3, 7, 17}, "too old"},
		{"garbage", [3]int{}, "unrecognised"},
	} {
		got, err := sqliteVersion(c.in)
		if c.wantErr != "" {
			if err == nil || !strings.Contains(err.Error(), c.wantErr) {
				t.Errorf("%q: err %v, want %q", c.in, err, c.wantErr)
			}
			continue
		}
		if err != nil || got != c.want {
			t.Errorf("%q: %v %v, want %v", c.in, got, err, c.want)
		}
	}
}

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
