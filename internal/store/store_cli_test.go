//go:build !modernc

package store

import (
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
