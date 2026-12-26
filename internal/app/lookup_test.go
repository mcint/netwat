package app

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/mcint/netcheck/internal/dnswire"
)

// A typed lookup's row: an answer summarises, NOERROR with no record of the
// type is OK ("no TXT record"), NXDOMAIN and other rcodes fail.
func TestTypedOutcome(t *testing.T) {
	msg := func(t *testing.T, h string) *dnswire.Msg {
		m, err := dnswire.ParseMsg(unhex(t, h))
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	answer := msg(t, `1234 8180 0001 0001 0000 0000 `+exQ+` 0010 0001
		c00c 0010 0001 0000012c 000c 0b 763d73706631202d616c6c`)
	empty := msg(t, `1234 8180 0001 0000 0000 0000 `+exQ+` 0010 0001`)
	nx := msg(t, `1234 8183 0001 0000 0000 0000 `+exQ+` 0010 0001`)
	servfail := msg(t, `1234 8182 0001 0000 0000 0000 `+exQ+` 0010 0001`)
	truncated := msg(t, `1234 8380 0001 0000 0000 0000 `+exQ+` 0010 0001`)
	cases := []struct {
		m      *dnswire.Msg
		err    error
		st     Status
		detail string
	}{
		{answer, nil, OK, `example.com → "v=spf1 -all"`},
		{empty, nil, OK, "example.com → no TXT record"},
		{nx, nil, Fail, "example.com  NXDOMAIN"},
		{servfail, nil, Fail, "example.com  SERVFAIL"},
		{nil, context.DeadlineExceeded, Fail, "example.com  timeout"},
		{nil, errors.New("connect: network is unreachable"), Skip, "example.com  no IPv6 route"},
		// UDP said "truncated" and the TCP retry failed: say so, not "no TXT record"
		{truncated, context.DeadlineExceeded, Fail, "example.com  truncated, TCP timeout"},
	}
	for _, c := range cases {
		st, d := typedOutcome("example.com", "TXT", c.m, c.err)
		if st != c.st || d != c.detail {
			t.Errorf("got %v %q, want %v %q", st, d, c.st, c.detail)
		}
	}
}

// The system path resolves addresses only: a non-address type is a Skip,
// without a query.
func TestLookupSystemSkipsNonAddressTypes(t *testing.T) {
	r := newRunner(&Opts{Timeout: time.Second})
	s := dnsSpec("system", "system", "", "", "example.com", false)
	s.qtype = "HTTPS"
	go func() {
		r.lookup(context.Background(), s)
		close(r.out)
	}()
	var got []Result
	for x := range r.out {
		got = append(got, x)
	}
	if len(got) != 1 {
		t.Fatalf("rows: %+v", got)
	}
	x := got[0]
	if x.Status != Skip || x.Detail != "system path resolves A/AAAA only" || x.Name != "system HTTPS" ||
		x.Kind != "lookup" || x.Class != "system" || x.QType != "HTTPS" {
		t.Errorf("row %+v", x)
	}
}
