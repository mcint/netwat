package main

import "testing"

func TestVersionString(t *testing.T) {
	cases := []struct {
		base, devN, rev string
		dirty           bool
		want            string
	}{
		{"0.5.1", "", "", false, "0.5.1"},
		{"0.5.1", "", "8533cc4abcdef", false, "0.5.1+8533cc4"},
		{"0.5.1", "", "8533cc4abcdef", true, "0.5.1+8533cc4.dirty"},
		{"0.5.1", "12", "8533cc4abcdef", false, "0.5.1.dev12+8533cc4"},
	}
	for _, c := range cases {
		if got := versionString(c.base, c.devN, c.rev, c.dirty); got != c.want {
			t.Errorf("versionString(%q,%q,%q,%v) = %q, want %q", c.base, c.devN, c.rev, c.dirty, got, c.want)
		}
	}
}
