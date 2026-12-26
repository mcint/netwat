package app

import (
	"strings"
	"testing"

	"github.com/mcint/netcheck/internal/oui"
)

func TestParseArpDarwin(t *testing.T) {
	ns := parseArpDarwin(fixture(t, "arp_an_darwin.txt"))
	if len(ns) != 12 {
		t.Fatalf("%d entries", len(ns))
	}
	gw := ns[0]
	if gw.IP != "192.168.42.1" || gw.MAC != "02:00:00:00:00:01" || gw.Iface != "en0" || gw.Permanent || gw.Fam != "4" {
		t.Errorf("gw %+v", gw)
	}
	if ns[9].MAC != "ff:ff:ff:ff:ff:ff" || !ns[10].Permanent || ns[10].MAC != "01:00:5e:00:00:fb" {
		t.Errorf("bcast/mcast %+v %+v", ns[9], ns[10])
	}
	inc := parseArpDarwin("? (192.168.42.30) at (incomplete) on en0 ifscope [ethernet]\n")
	if len(inc) != 1 || inc[0].MAC != "" || inc[0].IP != "192.168.42.30" {
		t.Errorf("incomplete %+v", inc)
	}
}

func TestParseNdpDarwin(t *testing.T) {
	ns := parseNdpDarwin(fixture(t, "ndp_an_darwin.txt"))
	if len(ns) != 26 {
		t.Fatalf("%d entries", len(ns))
	}
	if n := ns[0]; n.IP != "fd7a:115c:a1e0::1" || n.MAC != "" || n.Iface != "utun4" || !n.Permanent {
		t.Errorf("tailnet %+v", n)
	}
	var gw neigh
	for _, n := range ns {
		if n.IP == "fe80::ff:fe00:1" {
			gw = n
		}
	}
	if gw.MAC != "02:00:00:00:00:01" || gw.Iface != "en0" || !gw.Router || gw.Permanent || gw.State != "S" || gw.Fam != "6" {
		t.Errorf("v6 gw %+v", gw)
	}
	for _, n := range ns {
		if n.IP == "fe80::c6" && n.Router {
			t.Errorf("fe80::c6 has no router flag: %+v", n)
		}
	}
}

func TestParseIPNeigh(t *testing.T) {
	ns := parseIPNeigh(fixture(t, "ip_neigh_linux.txt"))
	if len(ns) != 6 {
		t.Fatalf("%d entries", len(ns))
	}
	if n := ns[0]; n.IP != "192.168.1.1" || n.MAC != "02:00:00:00:00:01" || n.Iface != "wlan0" || n.State != "REACHABLE" {
		t.Errorf("%+v", n)
	}
	if n := ns[2]; n.MAC != "" || n.State != "FAILED" {
		t.Errorf("failed %+v", n)
	}
	if n := ns[4]; !n.Router || n.Fam != "6" {
		t.Errorf("router %+v", n)
	}
}

func TestMACBits(t *testing.T) {
	for mac, want := range map[string][2]bool{
		"02:00:00:00:00:01": {true, false}, // locally administered (private)
		"e8:2c:6d:00:00:01": {false, false},
		"01:00:5e:00:00:fb": {false, true},
		"ff:ff:ff:ff:ff:ff": {true, true},
		"fa:00:00:00:00:0e": {true, false}, // a randomised Wi-Fi address
	} {
		if l, m := oui.MACLocal(mac), oui.MACMulticast(mac); l != want[0] || m != want[1] {
			t.Errorf("%s: local=%v multicast=%v", mac, l, m)
		}
	}
}

func TestRevName(t *testing.T) {
	if got := revName("192.168.42.1"); got != "1.42.168.192.in-addr.arpa" {
		t.Error(got)
	}
	if got := revName("fe80::1%en0"); got != "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.e.f.ip6.arpa" {
		t.Error(got)
	}
	if got := revName("nonsense"); got != "" {
		t.Error(got)
	}
}

func TestParseDnsSD(t *testing.T) {
	if got := parseDnsSD(fixture(t, "dnssd_ptr_nosuch_darwin.txt")); got != "" {
		t.Errorf("no-such-record gave %q", got)
	}
	if got := parseDnsSD(fixture(t, "dnssd_ptr_answer_darwin.txt")); got != "router-testnet.local." {
		t.Errorf("answer %q", got)
	}
	for f, want := range map[string]bool{"dnssd_ptr_nosuch_darwin.txt": true, "dnssd_ptr_answer_darwin.txt": true} {
		done := false
		for _, l := range strings.Split(fixture(t, f), "\n") {
			done = done || dnsSDDone(l)
		}
		if done != want {
			t.Errorf("%s: done=%v", f, done)
		}
	}
	if dnsSDDone("Timestamp     A/R  Flags         IF  Name                          Type   Class  Rdata") {
		t.Error("header settles it")
	}
}

func TestGatewayRow(t *testing.T) {
	x := gatewayRow(gwView{fam: "4", ip: "192.168.42.1", iface: "en0", mac: "02:00:00:00:00:01",
		name: "ControlPanel.Home.", nameSrc: "ptr"})
	if x.Section != "arp" || x.Kind != "gateway" || x.Status != Info || x.Cmd != "arp -an" {
		t.Errorf("%+v", x)
	}
	for _, s := range []string{"192.168.42.1", "02:00:00:00:00:01 · private", "ControlPanel.Home", "ptr"} {
		if !strings.Contains(x.Detail, s) {
			t.Errorf("detail %q lacks %q", x.Detail, s)
		}
	}
	x = gatewayRow(gwView{fam: "4", ip: "192.0.2.1", iface: "en0", mac: "e8:2c:6d:00:00:01", vendor: "SmartRG", ouiDB: "/db", domain: "Home"})
	if !strings.Contains(x.Detail, "e8:2c:6d:00:00:01 · e8:2c:6d SmartRG") || strings.Contains(x.Detail, "private") || !strings.Contains(x.Detail, "Home") || x.Cmd != "arp -an" {
		t.Errorf("vendor/domain %+v", x)
	}
	x = gatewayRow(gwView{fam: "4", ip: "192.0.2.1", iface: "en0", mac: "e8:2c:6d:00:00:01", ouiDB: "/db"})
	if !strings.Contains(x.Detail, "e8:2c:6d (unknown vendor)") || x.Cmd != "arp -an" {
		t.Errorf("unknown vendor %+v", x)
	}
	// no database: say so, and point at the command that fetches one
	x = gatewayRow(gwView{fam: "4", ip: "192.0.2.1", iface: "en0", mac: "e8:2c:6d:00:00:01"})
	if !strings.Contains(x.Detail, "e8:2c:6d (no OUI database)") || x.Cmd != "netcheck oui update" || x.Status != Info {
		t.Errorf("no db %+v", x)
	}
	// a private MAC needs no database
	x = gatewayRow(gwView{fam: "4", ip: "192.0.2.1", iface: "en0", mac: "02:00:00:00:00:01"})
	if x.Cmd != "arp -an" || strings.Contains(x.Detail, "database") {
		t.Errorf("private, no db %+v", x)
	}
	x = gatewayRow(gwView{fam: "4", ip: "192.0.2.1", iface: "en0"})
	if x.Status != Warn || !strings.Contains(x.Detail, "no MAC") {
		t.Errorf("unresolved %+v", x)
	}
	x = gatewayRow(gwView{fam: "4", ip: "100.64.0.1", iface: "utun4"})
	if x.Status != Info || !strings.Contains(x.Detail, "tunnel") {
		t.Errorf("utun %+v", x)
	}
	x = gatewayRow(gwView{fam: "6", ip: "fe80::ff:fe00:1", iface: "en0", mac: "02:00:00:00:00:01"})
	if x.Name != "gateway v6" || x.Cmd != "ndp -an" || x.Fam != "6" {
		t.Errorf("v6 %+v", x)
	}
}

func TestNeighRows(t *testing.T) {
	ns := append(parseArpDarwin(fixture(t, "arp_an_darwin.txt")), parseNdpDarwin(fixture(t, "ndp_an_darwin.txt"))...)
	rs := neighRows(ns, map[string]string{"02:00:00:00:00:02": "should-not-show"}, false, false)
	// permanent entries (own addresses, multicast, tunnels) and broadcast are noise
	for _, x := range rs {
		if strings.Contains(x.Detail, "ff:ff:ff:ff:ff:ff") || strings.HasPrefix(x.Name, "224.") || strings.Contains(x.Detail, "utun") {
			t.Errorf("noise row %+v", x)
		}
		if x.Section != "arp" || x.Kind != "neigh" || x.Cmd == "" {
			t.Errorf("row %+v", x)
		}
	}
	if len(rs) != 9+11 {
		t.Fatalf("%d rows", len(rs))
	}
	if rs[0].Name != "192.168.42.1" || rs[1].Name != "192.168.42.2" || rs[8].Name != "192.168.42.18" {
		t.Errorf("order %s %s %s", rs[0].Name, rs[1].Name, rs[8].Name)
	}
	if rs[9].Fam != "6" {
		t.Errorf("v6 after v4: %+v", rs[9])
	}
	if !strings.Contains(rs[1].Detail, "private") || strings.Contains(rs[1].Detail, "should-not-show") {
		t.Errorf("private MACs get no vendor: %q", rs[1].Detail)
	}
	if rs6 := neighRows(ns, nil, false, true); len(rs6) != 9 {
		t.Errorf("no6: %d rows", len(rs6))
	}
	one := []neigh{{IP: "192.0.2.7", MAC: "e8:2c:6d:00:00:07", Iface: "en0", Fam: "4"}, {IP: "192.0.2.8", MAC: "e8:2c:6d:00:00:08", Iface: "en0", Fam: "4"}}
	rv := neighRows(one, map[string]string{"e8:2c:6d:00:00:07": "SmartRG"}, false, false)
	if !strings.HasPrefix(rv[0].Detail, "e8:2c:6d:00:00:07 · e8:2c:6d SmartRG · en0") || !strings.HasPrefix(rv[1].Detail, "e8:2c:6d:00:00:08 · en0") {
		t.Errorf("vendor rows %q %q", rv[0].Detail, rv[1].Detail)
	}
}
