package main

import (
	"context"
	"strings"
	"testing"
	"time"
)

// consume filters unselected sections, prints in phase order and returns rows in arrival order.
func TestConsume(t *testing.T) {
	o := &Opts{Phases: []string{"reach", "dns"}, Sections: map[string]bool{"reach": true, "dns": true}, Order: "phase"}
	in := make(chan Result, 16)
	for _, x := range []Result{
		{Section: "dns", Kind: "lookup", Name: "d1"},
		{Section: "net", Kind: "iface", Name: "implicit"},
		sentinel("net"), sentinel("dns"),
		{Section: "reach", Kind: "tcp", Name: "r1"},
		sentinel("reach"),
	} {
		in <- x
	}
	close(in)
	var printed []Result
	rs := consume(context.Background(), in, o, func(x Result) { printed = append(printed, x) })
	if g, w := names(printed), "reach/r1 dns/d1"; g != w {
		t.Errorf("printed %s, want %s", g, w)
	}
	if g, w := names(rs), "dns/d1 reach/r1"; g != w {
		t.Errorf("results %s, want %s (arrival order, no sentinels or unselected rows)", g, w)
	}
}

// On cancel (Ctrl-C or the overall cap) the buffer flushes before the stream ends.
func TestConsumeFlushOnCancel(t *testing.T) {
	o := &Opts{Phases: []string{"reach", "dns"}, Sections: map[string]bool{"reach": true, "dns": true}, Order: "phase"}
	in := make(chan Result)
	ctx, cancel := context.WithCancel(context.Background())
	printed := make(chan Result, 16)
	done := make(chan []Result)
	go func() { done <- consume(ctx, in, o, func(x Result) { printed <- x }) }()
	in <- Result{Section: "dns", Kind: "lookup", Name: "d1"}
	in <- sentinel("dns") // reach still pending: nothing printed yet
	select {
	case x := <-printed:
		t.Fatalf("printed before cancel: %v", x)
	case <-time.After(20 * time.Millisecond):
	}
	cancel()
	select {
	case x := <-printed:
		if x.Name != "d1" {
			t.Errorf("flushed %v", x)
		}
	case <-time.After(time.Second):
		t.Fatal("no flush on cancel")
	}
	in <- Result{Section: "reach", Kind: "tcp", Name: "late"} // passes straight through
	if x := <-printed; x.Name != "late" {
		t.Errorf("after flush got %v", x)
	}
	close(in)
	if rs := <-done; len(rs) != 2 {
		t.Errorf("results %v", rs)
	}
}

func sentinel(ph string) Result { return Result{Section: ph, Kind: phaseDoneKind} }

func names(rs []Result) string {
	var s []string
	for _, x := range rs {
		s = append(s, x.Section+"/"+x.Name)
	}
	return strings.Join(s, " ")
}

func collect(phases []string, arrival bool) (*orderer, *[]Result) {
	var got []Result
	return newOrderer(phases, arrival, func(x Result) { got = append(got, x) }), &got
}

// Within a phase rows go by kind, class, family, then name, whatever the arrival order.
func TestOrdererRowRank(t *testing.T) {
	d, got := collect([]string{"reach", "dns", "net"}, false)
	in := []Result{
		{Section: "reach", Kind: "captive", Name: "captive portal"},
		{Section: "reach", Kind: "icmp", Class: "internet", Fam: "4", Name: "icmp quad9"},
		{Section: "reach", Kind: "tcp", Class: "gateway", Fam: "4", Name: "tcp gw"},
		{Section: "reach", Kind: "tcp", Class: "internet", Fam: "6", Name: "tcp quad9 v6"},
		{Section: "reach", Kind: "tcp", Class: "internet", Fam: "4", Name: "tcp quad9"},
		{Section: "reach", Kind: "tcp", Class: "internet", Fam: "4", Name: "tcp cloudflare"},
		{Section: "reach", Kind: "weird", Name: "unknown kind"},
		{Section: "dns", Kind: "canary", Name: "nx canary"},
		{Section: "dns", Kind: "lookup", Class: "custom", Name: "custom"},
		{Section: "dns", Kind: "lookup", Class: "stub", Name: "stub"},
		{Section: "dns", Kind: "lookup", Class: "system", Name: "system"},
		{Section: "dns", Kind: "lookup", Class: "lan", Name: "lan"},
		{Section: "dns", Kind: "lookup", Class: "public", Name: "public"},
		{Section: "dns", Kind: "lookup", Class: "tailnet", Name: "tailnet"},
		{Section: "dns", Kind: "lookup", Class: "os", Name: "os"},
		{Section: "net", Kind: "dnscfg", Name: "resolvers"},
		{Section: "net", Kind: "route", Name: "default"},
		{Section: "net", Kind: "iface", Name: "en0"},
		{Section: "net", Kind: "dhcp", Name: "dhcp"},
	}
	for _, x := range in {
		d.add(x)
	}
	for _, ph := range []string{"net", "dns", "reach"} {
		d.add(sentinel(ph))
	}
	want := "reach/tcp cloudflare reach/tcp quad9 reach/tcp quad9 v6 reach/tcp gw reach/icmp quad9 reach/captive portal reach/unknown kind " +
		"dns/system dns/public dns/lan dns/tailnet dns/stub dns/os dns/custom dns/nx canary " +
		"net/en0 net/default net/dhcp net/resolvers"
	if g := names(*got); g != want {
		t.Errorf("order:\n got %s\nwant %s", g, want)
	}
}

// A phase is released only when it and every earlier selected phase are done.
func TestOrdererReleaseOnSentinels(t *testing.T) {
	d, got := collect([]string{"reach", "dns", "net"}, false)
	d.add(Result{Section: "dns", Kind: "lookup", Class: "system", Name: "d1"})
	d.add(Result{Section: "net", Kind: "iface", Name: "n1"})
	d.add(sentinel("net"))
	d.add(sentinel("dns"))
	if len(*got) != 0 {
		t.Fatalf("released before reach was done: %s", names(*got))
	}
	d.add(Result{Section: "reach", Kind: "tcp", Name: "r1"})
	d.add(sentinel("arp")) // not selected (e.g. an implicit dep): ignored
	if len(*got) != 0 {
		t.Fatalf("released early: %s", names(*got))
	}
	d.add(sentinel("reach"))
	if g, w := names(*got), "reach/r1 dns/d1 net/n1"; g != w {
		t.Errorf("got %s, want %s", g, w)
	}
}

// Released in pieces: reach alone first, then dns once it completes.
func TestOrdererReleasesIncrementally(t *testing.T) {
	d, got := collect([]string{"reach", "dns"}, false)
	d.add(Result{Section: "reach", Kind: "tcp", Name: "r1"})
	d.add(sentinel("reach"))
	if g := names(*got); g != "reach/r1" {
		t.Fatalf("got %q", g)
	}
	d.add(Result{Section: "dns", Kind: "lookup", Name: "d1"})
	if g := names(*got); g != "reach/r1" {
		t.Fatalf("dns released before its sentinel: %q", g)
	}
	d.add(sentinel("dns"))
	if g := names(*got); g != "reach/r1 dns/d1" {
		t.Fatalf("got %q", g)
	}
}

// On cancel or cap, whatever is buffered goes out in phase order, and later rows pass straight through.
func TestOrdererFlush(t *testing.T) {
	d, got := collect([]string{"reach", "dns", "net"}, false)
	d.add(Result{Section: "net", Kind: "iface", Name: "n1"})
	d.add(Result{Section: "dns", Kind: "lookup", Name: "d2"})
	d.add(Result{Section: "dns", Kind: "lookup", Name: "d1"})
	d.add(sentinel("dns"))
	d.flush()
	if g, w := names(*got), "dns/d1 dns/d2 net/n1"; g != w {
		t.Fatalf("flush: got %s, want %s", g, w)
	}
	d.add(Result{Section: "reach", Kind: "tcp", Name: "late"})
	if g := names(*got); !strings.HasSuffix(g, "reach/late") {
		t.Errorf("row after flush not passed through: %s", g)
	}
	d.flush() // idempotent
	if len(*got) != 4 {
		t.Errorf("double flush re-emitted: %s", names(*got))
	}
}

// Arrival order prints at once and ignores sentinels.
func TestOrdererArrival(t *testing.T) {
	d, got := collect([]string{"reach", "dns"}, true)
	d.add(Result{Section: "dns", Kind: "lookup", Name: "d1"})
	d.add(Result{Section: "reach", Kind: "tcp", Name: "r1"})
	d.add(sentinel("dns"))
	if g, w := names(*got), "dns/d1 reach/r1"; g != w {
		t.Errorf("got %s, want %s", g, w)
	}
}
