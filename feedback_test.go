package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// v0.6.1: behaviour from first real use (docs/specs/cli.md, second pass).

func TestNoRoute(t *testing.T) {
	for s, want := range map[string]bool{
		"dial tcp [2620:fe::fe]:443: connect: no route to host": true,
		"dial udp [2620:fe::fe]:53: connect: no route to host":  true,
		"ping6: UDP connect: No route to host":                  true,
		"connect: network is unreachable":                       true,
		"socket: address family not supported by protocol":      true,
		"ping: sendto: No route to host":                        true,
		"i/o timeout":                                           false,
		"connection refused":                                    false,
	} {
		if got := noRoute(errors.New(s)); got != want {
			t.Errorf("noRoute(%q) = %v", s, got)
		}
	}
}

func TestQuickIsQuad9Only(t *testing.T) {
	p, err := resolveProfile("quick", nil, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, tg := range append(append([]target{}, p.Reach...), p.DNS...) {
		if tg.label != "quad9" {
			t.Errorf("quick has %v; want Quad9 only", tg)
		}
	}
	if len(p.Reach) != 2 {
		t.Errorf("quick reach = %v, want v4+v6", p.Reach)
	}
	if len(p.Captive) != 1 || p.Captive[0] != captiveDefault("darwin", nil) && p.Captive[0] != captiveDefault(goosForTest, nil) {
		t.Errorf("quick captive = %v", p.Captive)
	}
}

const goosForTest = "darwin"

func TestCaptiveDefault(t *testing.T) {
	read := func(m map[string]string) func(string) ([]byte, error) {
		return func(p string) ([]byte, error) {
			if v, ok := m[p]; ok {
				return []byte(v), nil
			}
			return nil, errors.New("missing")
		}
	}
	cases := []struct {
		goos  string
		files map[string]string
		want  string
	}{
		{"darwin", nil, "apple"},
		{"windows", nil, "windows"},
		{"linux", map[string]string{"/etc/os-release": "NAME=Ubuntu\nID=ubuntu\n"}, "ubuntu"},
		{"linux", map[string]string{"/etc/os-release": "ID=arch\n"}, "arch"},
		{"linux", map[string]string{"/etc/os-release": "ID=\"fedora\"\n"}, "fedora"},
		{"linux", map[string]string{"/etc/os-release": "ID=gentoo\n"}, "gnome"},
		{"linux", map[string]string{
			"/etc/os-release":                         "ID=ubuntu\n",
			"/etc/NetworkManager/NetworkManager.conf": "[main]\n[connectivity]\nuri=http://nmcheck.gnome.org/check_network_status.txt\n",
		}, "gnome"},
	}
	for _, c := range cases {
		if got := captiveDefault(c.goos, read(c.files)); got != c.want {
			t.Errorf("%s %v: %s, want %s", c.goos, c.files, got, c.want)
		}
	}
}

func TestCaptiveJudge(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/ok", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("<HTML>Success</HTML>")) })
	mux.HandleFunc("/204", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })
	mux.HandleFunc("/portal", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://login.example/", http.StatusFound)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	for _, c := range []struct {
		ep   captiveEP
		want Status
	}{
		{captiveEP{"apple", srv.URL + "/ok", 200, "Success"}, OK},
		{captiveEP{"android", srv.URL + "/204", 204, ""}, OK},
		{captiveEP{"apple", srv.URL + "/portal", 200, "Success"}, Warn},
		{captiveEP{"android", srv.URL + "/ok", 204, ""}, Warn},
	} {
		r := newRunner(&Opts{Timeout: 2e9})
		go func() { r.captiveProbe(context.Background(), c.ep); close(r.out) }()
		x := <-r.out
		if x.Status != c.want {
			t.Errorf("%s %s: %s (%s), want %s", c.ep.name, c.ep.url, x.Status, x.Detail, c.want)
		}
		if !strings.Contains(x.Name, c.ep.name) {
			t.Errorf("row name %q should carry endpoint %q", x.Name, c.ep.name)
		}
	}
}

func TestLooksLikeName(t *testing.T) {
	for s, want := range map[string]bool{
		"github.com": true, "example.com.": true, "9.9.9.9": true, "2620:fe::fe": true, "router.home": true,
		"history": false, "mtr": false, "speed": false, "-v": false, "a..b": false, "dns:cf": false, "": false,
	} {
		if got := looksLikeName(s); got != want {
			t.Errorf("looksLikeName(%q) = %v", s, got)
		}
	}
}

// An explicitly named DNS server (dns:192.0.2.1) failing must not end "all good".
func TestVerdictCustomServerFails(t *testing.T) {
	o := &Opts{Sections: map[string]bool{"dns": true}, Phases: []string{"dns"}}
	rs := []Result{
		{Section: "dns", Kind: "lookup", Class: "system", Status: OK},
		{Section: "dns", Kind: "lookup", Class: "custom", Status: Fail, Target: "192.0.2.1"},
	}
	v := verdict(rs, o)
	if v.facts["dns-custom"] != bad || v.exit < 1 || !strings.Contains(strings.Join(v.notes, " "), "192.0.2.1") {
		t.Errorf("facts %v exit %d notes %v", v.facts, v.exit, v.notes)
	}
}

func TestVerdictNothingRan(t *testing.T) {
	v := verdict(nil, &Opts{Sections: map[string]bool{"reach": true}, Phases: []string{"reach"}})
	if v.exit != 1 || !strings.Contains(strings.Join(v.notes, " "), "nothing ran") {
		t.Errorf("empty run: exit %d notes %v", v.exit, v.notes)
	}
}

func TestVerdictEmptyPhase(t *testing.T) {
	o := &Opts{Sections: map[string]bool{"reach": true, "pub": true}, Phases: []string{"reach", "pub"}}
	rs := []Result{{Section: "reach", Kind: "tcp", Class: "internet", Fam: "4", Status: OK}}
	v := verdict(rs, o)
	if v.exit != 1 || !strings.Contains(strings.Join(v.notes, " "), "pub: no checks ran") {
		t.Errorf("exit %d notes %v", v.exit, v.notes)
	}
}

func TestVerdictV6NoRouteIsNotBroken(t *testing.T) {
	o := &Opts{Sections: map[string]bool{"reach": true}, Phases: []string{"reach"}}
	rs := []Result{
		{Section: "reach", Kind: "tcp", Class: "internet", Fam: "4", Status: OK},
		{Section: "reach", Kind: "tcp", Class: "internet", Fam: "6", Status: Skip, Detail: "no IPv6 route"},
		{Section: "reach", Kind: "icmp", Class: "internet", Fam: "6", Status: Skip, Detail: "no IPv6 route"},
	}
	v := verdict(rs, o)
	if v.facts["v6"] != skipped || v.exit != 0 {
		t.Errorf("v6 = %v exit %d notes %v", v.facts["v6"], v.exit, v.notes)
	}
	if !strings.Contains(strings.Join(v.notes, " "), "no IPv6 route") {
		t.Errorf("notes %v", v.notes)
	}
}
