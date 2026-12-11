package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"syscall"
	"testing"
)

func methodNames(ms []pubMethod) string {
	var s []string
	for _, m := range ms {
		s = append(s, m.name+m.fam)
	}
	return strings.Join(s, ",")
}

func TestPubMethods(t *testing.T) {
	for _, c := range []struct {
		profile string
		no6     bool
		want    string
	}{
		{"quick", false, "cloudflare4,cloudflare6"},
		{"quick", true, "cloudflare4"},
		{"work", false, "cloudflare4,cloudflare6"}, // a named profile is quick
		{"all", false, "cloudflare4,opendns4,google4,https4,cloudflare6,opendns6,https6"},
		{"all", true, "cloudflare4,opendns4,google4,https4"},
	} {
		if got := methodNames(pubMethods(c.profile, false, c.no6)); got != c.want {
			t.Errorf("%s no6=%v: got %s want %s", c.profile, c.no6, got, c.want)
		}
	}
	for _, m := range pubMethods("all", false, false) {
		if m.cmd == "" {
			t.Errorf("%s%s: no Cmd hint", m.name, m.fam)
		}
	}
}

func ans(name, fam, ip string, err error) pubAns {
	return pubAns{m: pubMethod{name: name, fam: fam, server: "192.0.2.53", cmd: "dig " + name}, ip: ip, err: err}
}

func statuses(rs []Result) string {
	var s []string
	for _, x := range rs {
		s = append(s, fmt.Sprintf("%s:%s", x.Name, x.Status))
	}
	return strings.Join(s, " ")
}

func TestJudgePubAgree(t *testing.T) {
	rs := judgePub([]pubAns{
		ans("cloudflare", "4", "203.0.113.7", nil),
		ans("opendns", "4", "203.0.113.7", nil),
		ans("google", "4", "203.0.113.7", nil),
	}, 0)
	if got := statuses(rs); got != "v4 cloudflare:ok v4 opendns:ok v4 google:ok" {
		t.Fatal(got)
	}
	for _, x := range rs {
		if x.Section != "pub" || x.Fam != "4" || x.Detail != "203.0.113.7" || x.Cmd == "" {
			t.Errorf("row %+v", x)
		}
	}
}

func TestJudgePubMinorityWarns(t *testing.T) {
	rs := judgePub([]pubAns{
		ans("cloudflare", "4", "203.0.113.7", nil),
		ans("opendns", "4", "203.0.113.7", nil),
		ans("https", "4", "198.51.100.1", nil),
	}, 0)
	if got := statuses(rs); got != "v4 cloudflare:ok v4 opendns:ok v4 https:warn" {
		t.Fatal(got)
	}
	if d := rs[2].Detail; !strings.Contains(d, "198.51.100.1") || !strings.Contains(d, "203.0.113.7") {
		t.Fatalf("detail %q", d)
	}
}

func TestJudgePubTieWarnsAll(t *testing.T) {
	rs := judgePub([]pubAns{
		ans("cloudflare", "4", "203.0.113.7", nil),
		ans("opendns", "4", "198.51.100.1", nil),
	}, 0)
	if got := statuses(rs); got != "v4 cloudflare:warn v4 opendns:warn" {
		t.Fatal(got)
	}
}

func TestJudgePubFamiliesIndependent(t *testing.T) {
	// a v6 answer differing from v4 is expected, not a disagreement
	rs := judgePub([]pubAns{
		ans("cloudflare", "4", "203.0.113.7", nil),
		ans("cloudflare", "6", "2001:db8::7", nil),
	}, 0)
	if got := statuses(rs); got != "v4 cloudflare:ok v6 cloudflare:ok" {
		t.Fatal(got)
	}
}

func TestJudgePubNoRouteSkipsFamily(t *testing.T) {
	noRoute := &netOpErr{syscall.EHOSTUNREACH}
	rs := judgePub([]pubAns{
		ans("cloudflare", "4", "203.0.113.7", nil),
		ans("cloudflare", "6", "", noRoute),
		ans("opendns", "6", "", errors.New("dial udp [2620:119:35::35]:53: connect: no route to host")),
	}, 0)
	if got := statuses(rs); got != "v4 cloudflare:ok v6:skip" {
		t.Fatal(got)
	}
	if !strings.Contains(rs[1].Detail, "no IPv6 route") || rs[1].Cmd == "" {
		t.Fatalf("skip row %+v", rs[1])
	}
}

func TestJudgePubFailures(t *testing.T) {
	rs := judgePub([]pubAns{
		ans("cloudflare", "4", "", context.DeadlineExceeded),
		ans("opendns", "4", "", errors.New("REFUSED")),
		ans("google", "4", "203.0.113.7", nil),
	}, 0)
	if got := statuses(rs); got != "v4 cloudflare:fail v4 opendns:fail v4 google:ok" {
		t.Fatal(got)
	}
	if rs[0].Detail != "timeout" || rs[1].Detail != "REFUSED" {
		t.Fatalf("details %q %q", rs[0].Detail, rs[1].Detail)
	}
}

func TestJudgePubVerboseNamesQuery(t *testing.T) {
	a := ans("cloudflare", "4", "203.0.113.7", nil)
	a.m.query = "TXT CH whoami.cloudflare"
	rs := judgePub([]pubAns{a}, 1)
	if d := rs[0].Detail; !strings.Contains(d, "whoami.cloudflare") || !strings.Contains(d, "@192.0.2.53") {
		t.Fatalf("verbose detail %q", d)
	}
}

type netOpErr struct{ e error }

func (n *netOpErr) Error() string { return "dial: " + n.e.Error() }
func (n *netOpErr) Unwrap() error { return n.e }
