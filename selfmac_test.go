package main

import (
	"net"
	"strings"
	"testing"
	"time"
)

// Own MAC per run (docs/specs/cli.md § Record): MAC rotation shows up per network.
func TestSelfMACRecordedPerNet(t *testing.T) {
	isolate(t)
	mac := func(s string) net.HardwareAddr { hw, _ := net.ParseMAC(s); return hw }
	o := &Opts{Profile: "quick", Phases: []string{"net"}}
	for _, own := range []string{"02:00:00:00:00:01", "00:1b:63:00:00:02"} {
		ni := &NetInfo{GW4: "192.0.2.1", GW4If: "en0", GWMAC: "aa:bb:cc:00:00:09",
			Ifaces: []Iface{{Name: "en0", MAC: mac(own)}}}
		if saveRun(o, ni, nil, Verdict{}, time.Millisecond) == "" {
			t.Fatal("saveRun failed")
		}
	}
	got, code := historyOut(t, "-by-net")
	if code != 0 || !strings.Contains(got, "own 00:1b:63:00:00:02 02:00:00:00:00:01*") {
		t.Errorf("by-net should list own MACs (private marked *):\n%s", got)
	}
}

func TestSelfMACFallsBackFromTunnel(t *testing.T) {
	mac, _ := net.ParseMAC("02:00:00:00:00:07")
	ni := &NetInfo{GW4If: "utun4", DHCP: &DHCP{Iface: "en0"},
		Ifaces: []Iface{{Name: "utun4"}, {Name: "en0", MAC: mac}}}
	ifc, hw, priv := selfMAC(ni)
	if ifc != "en0" || hw != "02:00:00:00:00:07" || !priv {
		t.Errorf("selfMAC = %s %s %v", ifc, hw, priv)
	}
}
