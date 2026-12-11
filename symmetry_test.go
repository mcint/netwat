package main

import (
	"context"
	"strings"
	"testing"
)

// v0.6.2: neither family is special in syntax (docs/specs/cli.md § Family symmetry).

func TestFamOK(t *testing.T) {
	for _, c := range []struct {
		no4, no6 bool
		f        string
		want     bool
	}{{false, false, "4", true}, {false, false, "6", true}, {false, true, "6", false}, {true, false, "4", false}, {true, false, "6", true}} {
		if got := (&Opts{No4: c.no4, No6: c.no6}).famOK(c.f); got != c.want {
			t.Errorf("no4=%v no6=%v fam %s: %v", c.no4, c.no6, c.f, got)
		}
	}
}

func TestOnly6Profile(t *testing.T) {
	o := &Opts{Profile: "all", No4: true}
	for _, tg := range append(append([]target{}, o.profile().Reach...), o.profile().DNS...) {
		if tg.fam != "6" {
			t.Errorf("-6 profile still has %v", tg)
		}
	}
	for _, m := range pubMethods("all", true, false) {
		if m.fam != "6" {
			t.Errorf("-6 pub still has %+v", m)
		}
	}
}

func TestRowNamesCarryFamily(t *testing.T) {
	r := newRunner(&Opts{Timeout: 1})
	go func() {
		r.tcp(context.Background(), "internet", target{"quad9", "192.0.2.1", "4"})
		close(r.out)
	}()
	x := <-r.out
	if !strings.HasPrefix(x.Name, "tcp4 ") {
		t.Errorf("v4 tcp row name %q, want tcp4 …", x.Name)
	}
}

func TestDefaultRouteRowsSymmetric(t *testing.T) {
	rows := func(ni *NetInfo, o *Opts) map[string]Result {
		r := newRunner(o)
		go func() { r.emitNet(ni); close(r.out) }()
		m := map[string]Result{}
		for x := range r.out {
			if x.Kind == "route" {
				m[x.Name] = x
			}
		}
		return m
	}
	// v4 only: v6 row exists as a Skip
	m := rows(&NetInfo{GW4: "192.0.2.1", GW4If: "en0"}, &Opts{})
	if m["default v6"].Status != Skip || m["default v4"].Status != Info {
		t.Errorf("v4-only: %+v", m)
	}
	// v6 only: v4 row is a Skip, not a Warn
	m = rows(&NetInfo{GW6: "fe80::1", GW6If: "en0"}, &Opts{})
	if m["default v4"].Status != Skip || m["default v6"].Status != Info {
		t.Errorf("v6-only: %+v", m)
	}
	// neither: no route at all is a Fail
	m = rows(&NetInfo{}, &Opts{})
	if m["default v4"].Status != Fail && m["default"].Status != Fail {
		t.Errorf("no route: %+v", m)
	}
}

func TestVerdictV4SkippedIsSymmetric(t *testing.T) {
	o := &Opts{Sections: map[string]bool{"reach": true}, Phases: []string{"reach"}}
	rs := []Result{
		{Section: "reach", Kind: "tcp", Class: "internet", Fam: "6", Status: OK},
		{Section: "reach", Kind: "tcp", Class: "internet", Fam: "4", Status: Skip, Detail: "no IPv4 route"},
	}
	v := verdict(rs, o)
	if v.exit != 0 || !strings.Contains(strings.Join(v.notes, " "), "no IPv4 route") {
		t.Errorf("exit %d notes %v", v.exit, v.notes)
	}
}

func TestArpNameLookupGate(t *testing.T) {
	for _, c := range []struct {
		prof string
		v    int
		want bool
	}{{"quick", 0, false}, {"quick", 1, true}, {"all", 0, true}} {
		if got := deepSources(&Opts{Profile: c.prof, V: c.v}); got != c.want {
			t.Errorf("%s -v%d: %v", c.prof, c.v, got)
		}
	}
}

func TestGatewayRowNameSkipped(t *testing.T) {
	x := gatewayRow(gwView{fam: "4", ip: "192.0.2.1", iface: "en0", mac: "02:00:00:00:00:01", domain: "Home", nameSkipped: true})
	if !strings.Contains(x.Detail, "name: -v") || strings.Contains(x.Detail, "no name answered") {
		t.Errorf("quick gateway row %q should defer the name to -v, not claim nothing answered", x.Detail)
	}
}
