package app

import (
	"bytes"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/mcint/netcheck/internal/store"
)

// Contract: docs/specs/cli.md § place. All MACs here are made up.

const (
	macHome   = "00:11:22:00:00:01"
	macOffice = "00:11:22:00:00:02"
	macNew    = "00:11:22:00:00:03"
	macVRRP   = "00:00:5e:00:01:0a"
	devTV     = "00:aa:bb:00:00:01"
	devNAS    = "00:aa:bb:00:00:02"
	devPrint  = "00:aa:bb:00:00:03"
)

func homeFP() netFP {
	return netFP{MAC: macHome, GW: "192.168.1.1", LAN: "192.168.1.0/24", DHCP: "192.168.1.1", Domain: "Home",
		Devs: []string{devTV, devNAS}}
}

func officeFP() netFP {
	return netFP{MAC: macOffice, GW: "10.2.0.1", LAN: "10.2.0.0/16", DHCP: "10.2.0.5", Domain: "corp.example"}
}

// at pretends the machine is on the given network for `place` scans.
func at(t *testing.T, fp netFP) {
	t.Helper()
	old := placeScan
	t.Cleanup(func() { placeScan = old })
	placeScan = func() netFP { return fp }
}

func placeOut(t *testing.T, args ...string) (string, int) {
	t.Helper()
	var b bytes.Buffer
	code := placeCmd(&b, args)
	return b.String(), code
}

func mustPlace(t *testing.T, args ...string) string {
	t.Helper()
	out, code := placeOut(t, args...)
	if code != 0 {
		t.Fatalf("place %v: exit %d: %s", args, code, out)
	}
	return out
}

func hw(s string) net.HardwareAddr { m, _ := net.ParseMAC(s); return m }

// logRun records a run on a network, as a check would.
func logRun(t *testing.T, mac, lan, gw, domain string, arp string) {
	t.Helper()
	ni := &NetInfo{GW4: gw, GW4If: "en0", GWMAC: mac, DHCP: &DHCP{Iface: "en0", Domain: domain, Server: gw, Router: gw},
		Ifaces: []Iface{{Name: "en0", Addrs: []string{lan}, MAC: hw("02:00:00:00:00:99")}}}
	if saveRun(sampleOpts(RawCmd{Cmd: "arp -an", Out: arp}), ni, nil, Verdict{}, time.Millisecond) == "" {
		t.Fatal("saveRun failed")
	}
}

func TestFingerprint(t *testing.T) {
	table := []neigh{
		{IP: "192.168.1.1", MAC: macHome, Iface: "en0", Fam: "4"},
		{IP: "192.168.1.20", MAC: devTV, Iface: "en0", Fam: "4"},
		{IP: "192.168.1.21", MAC: devTV, Iface: "en0", Fam: "4"},                               // same device twice
		{IP: "192.168.1.30", MAC: "02:00:00:00:00:30", Iface: "en0", Fam: "4"},                 // private: rotates
		{IP: "192.168.1.255", MAC: "ff:ff:ff:ff:ff:ff", Iface: "en0", Fam: "4"},                // broadcast
		{IP: "192.168.1.9", MAC: "00:aa:bb:00:00:99", Iface: "en0", Fam: "4", Permanent: true}, // ourselves
		{IP: "10.9.9.9", MAC: devPrint, Iface: "en0", Fam: "4"},                                // not on this LAN
		{IP: "192.168.1.40", MAC: devPrint, Iface: "bridge100", Fam: "4"},                      // another interface
	}
	en0 := Iface{Name: "en0", Addrs: []string{"fd00::5/64", "192.168.1.9/24"}, MAC: hw("00:aa:bb:00:00:99")}
	dhcp := &DHCP{Iface: "en0", Domain: "Home", Server: "192.168.1.1", Router: "192.168.1.1"}
	want := netFP{MAC: macHome, GW: "192.168.1.1", LAN: "192.168.1.0/24", DHCP: "192.168.1.1", Domain: "Home", Devs: []string{devTV}}

	plain := &NetInfo{GW4: "192.168.1.1", GW4If: "en0", GWMAC: "0:11:22:0:0:1", DHCP: dhcp, Ifaces: []Iface{en0}}
	if got := fingerprint(plain, table); !reflect.DeepEqual(got, want) {
		t.Errorf("plain:\n got %+v\nwant %+v", got, want)
	}
	// a VPN default route must not hide the physical network
	vpn := &NetInfo{GW4: "100.64.0.1", GW4If: "utun4", DHCP: dhcp, Ifaces: []Iface{{Name: "utun4", Addrs: []string{"100.64.0.2/32"}}, en0}}
	if got := fingerprint(vpn, table); !reflect.DeepEqual(got, want) {
		t.Errorf("vpn:\n got %+v\nwant %+v", got, want)
	}
	// v6-only: the gateway's MAC comes from the neighbour table
	v6 := &NetInfo{GW6: "fe80::1%en0", GW6If: "en0", Ifaces: []Iface{{Name: "en0", Addrs: []string{"2001:db8::5/64"}}}}
	if got := fingerprint(v6, []neigh{{IP: "fe80::1", MAC: macHome, Iface: "en0", Fam: "6"}}); got.id() != "mac:"+macHome {
		t.Errorf("v6-only id = %s", got.id())
	}
	if got := fingerprint(nil, nil).id(); got != "none" {
		t.Errorf("no network: %s", got)
	}
}

func TestIDLadder(t *testing.T) {
	for _, c := range []struct {
		fp     netFP
		want   string
		strong bool
	}{
		{homeFP(), "mac:" + macHome, true},
		{netFP{MAC: macVRRP, LAN: "10.0.0.0/24", GW: "10.0.0.1", Domain: "lab"}, "shared:" + macVRRP + ",10.0.0.0/24,lab", true},
		{netFP{LAN: "10.0.0.0/24", GW: "10.0.0.1", Domain: "lab"}, "lan:10.0.0.0/24,10.0.0.1,lab", false},
		{netFP{LAN: "10.0.0.0/24", GW: "10.0.0.1"}, "lan:10.0.0.0/24,10.0.0.1", false},
		{netFP{}, "none", false},
	} {
		if got := c.fp.id(); got != c.want || strongID(got) != c.strong {
			t.Errorf("id = %q strong=%v, want %q %v", got, strongID(got), c.want, c.strong)
		}
	}
}

// The always-simple form: one line, the ID last, exit 0 named / 1 unnamed / 2 no network.
func TestPlaceSimpleForm(t *testing.T) {
	isolate(t)
	at(t, homeFP())
	if out, code := placeOut(t); out != "mac:"+macHome+"\n" || code != 1 {
		t.Errorf("unnamed: %q exit %d", out, code)
	}
	mustPlace(t, "save", "home")
	if out, code := placeOut(t); out != "home mac:"+macHome+"\n" || code != 0 {
		t.Errorf("named: %q exit %d", out, code)
	}
	at(t, netFP{})
	if out, code := placeOut(t); out != "none\n" || code != 2 {
		t.Errorf("no network: %q exit %d", out, code)
	}
}

func TestPlaceInfersFromKnownDevices(t *testing.T) {
	isolate(t)
	at(t, homeFP())
	mustPlace(t, "save", "home")
	swapped := homeFP()
	swapped.MAC = macNew // new router, same TV and NAS
	at(t, swapped)
	if out, code := placeOut(t); out != "~home mac:"+macNew+"\n" || code != 0 {
		t.Errorf("router swap: %q exit %d", out, code)
	}
	if out := mustPlace(t, "-v"); !strings.Contains(out, "2 devices") {
		t.Errorf("-v should say why:\n%s", out)
	}
	swapped.Devs = []string{devTV} // one device is not enough
	at(t, swapped)
	if out, code := placeOut(t); strings.Contains(out, "home") || code != 1 {
		t.Errorf("one shared device: %q exit %d", out, code)
	}
	// a tie between two places infers nothing
	second := officeFP()
	second.Devs = homeFP().Devs
	at(t, second)
	mustPlace(t, "save", "office", "--force")
	swapped.Devs = homeFP().Devs
	at(t, swapped)
	if out, _ := placeOut(t); out != "mac:"+macNew+"\n" {
		t.Errorf("tie: %q", out)
	}
}

// A LAN-only match is everywhere (192.168.1.0/24): shown as inferred, never as fact.
func TestPlaceWeakIDIsInferred(t *testing.T) {
	isolate(t)
	fp := homeFP()
	fp.MAC, fp.Devs = "", nil
	at(t, fp)
	if out := mustPlace(t, "save", "shed"); !strings.Contains(out, "weak") {
		t.Errorf("saving a weak ID should say so: %s", out)
	}
	if out, _ := placeOut(t); !strings.HasPrefix(out, "~shed lan:") {
		t.Errorf("weak: %q", out)
	}
}

func TestPlaceSaveConflicts(t *testing.T) {
	isolate(t)
	at(t, homeFP())
	mustPlace(t, "save", "home")
	if out := mustPlace(t, "save", "Home"); !strings.Contains(out, "already") {
		t.Errorf("same name again is a no-op: %s", out)
	}

	// this network already has a name
	out, code := placeOut(t, "save", "cabin")
	if code != 1 || !strings.Contains(out, "home") || !strings.Contains(out, "--force") {
		t.Errorf("renaming by save: exit %d %s", code, out)
	}

	// the name belongs to another network
	at(t, officeFP())
	out, code = placeOut(t, "save", "home")
	if code != 1 || !strings.Contains(out, macHome) || !strings.Contains(out, "--add") {
		t.Errorf("name in use: exit %d %s", code, out)
	}
	if _, code = placeOut(t, "save", "home", "--force"); code != 1 {
		t.Error("--force must not merge networks; that is --add")
	}
	mustPlace(t, "save", "--add", "HOME") // flags anywhere; keeps the existing spelling
	if out, _ := placeOut(t); out != "home mac:"+macOffice+"\n" {
		t.Errorf("second network of home: %q", out)
	}

	// devices say this is home: another name needs --force
	moved := homeFP()
	moved.MAC = macNew
	at(t, moved)
	out, code = placeOut(t, "save", "studio")
	if code != 1 || !strings.Contains(out, "2 devices") || !strings.Contains(out, "home") {
		t.Errorf("devices disagree: exit %d %s", code, out)
	}
	mustPlace(t, "save", "studio", "--force")

	for _, bad := range []string{"", "two words", "-x", "~home", "a/b", "x\x1b[2J", strings.Repeat("a", 41)} {
		if _, code := placeOut(t, "save", "--", bad); code != 3 {
			t.Errorf("name %q: exit %d, want 3", bad, code)
		}
	}
	at(t, netFP{})
	if _, code := placeOut(t, "save", "nowhere"); code != 2 {
		t.Errorf("no network: exit %d, want 2", code)
	}
}

func TestPlaceSaveReportsDrift(t *testing.T) {
	isolate(t)
	at(t, homeFP())
	mustPlace(t, "save", "home")
	fp := homeFP()
	fp.LAN, fp.GW = "192.168.7.0/24", "192.168.7.1"
	at(t, fp)
	if out := mustPlace(t, "save", "home"); !strings.Contains(out, "192.168.1.0/24") || !strings.Contains(out, "192.168.7.0/24") {
		t.Errorf("LAN change should be reported: %s", out)
	}
	at(t, netFP{MAC: "02:00:00:00:00:64", LAN: "172.20.10.0/28", GW: "172.20.10.1"})
	if out := mustPlace(t, "save", "phone"); !strings.Contains(out, "hotspot") {
		t.Errorf("hotspot: %s", out)
	}
}

// Naming later, from what runs learned, with no scan at all.
func TestPlaceSaveFromHistory(t *testing.T) {
	isolate(t)
	at(t, netFP{})
	arp := "? (192.168.1.20) at 0:aa:bb:0:0:1 on en0 ifscope [ethernet]\n? (192.168.1.21) at 0:aa:bb:0:0:2 on en0 ifscope [ethernet]\n"
	logRun(t, macHome, "192.168.1.9/24", "192.168.1.1", "Home", arp)
	logRun(t, macHome, "192.168.1.9/24", "192.168.1.1", "Home", arp)
	logRun(t, macOffice, "10.2.0.9/16", "10.2.0.1", "corp.example", "")

	mustPlace(t, "save", "office", "--last")
	mustPlace(t, "save", "home", "--run", "-2")
	list := mustPlace(t, "list")
	for _, want := range []string{"home", "office", "192.168.1.0/24", "corp.example"} {
		if !strings.Contains(list, want) {
			t.Errorf("list lacks %q:\n%s", want, list)
		}
	}
	// devices were learned from the runs, so a router swap is still recognised
	at(t, netFP{MAC: macNew, LAN: "192.168.1.0/24", GW: "192.168.1.1", Devs: []string{devTV, devNAS}})
	if out, _ := placeOut(t); !strings.HasPrefix(out, "~home ") {
		t.Errorf("learned devices: %q", out)
	}
	if _, code := placeOut(t, "save", "x", "--run", "99"); code != 1 {
		t.Errorf("missing run: exit %d", code)
	}
	if _, code := placeOut(t, "save", "x", "--last", "--run", "1"); code != 3 {
		t.Errorf("--last with --run: exit %d, want 3", code)
	}
	if hist, _ := historyOut(t, "-by-net"); !strings.Contains(hist, "place home") {
		t.Errorf("by-net should name places:\n%s", hist)
	}
}

func TestPlaceRenameForget(t *testing.T) {
	isolate(t)
	at(t, homeFP())
	mustPlace(t, "save", "home")
	at(t, officeFP())
	mustPlace(t, "save", "office")
	if out, code := placeOut(t, "rename", "home", "office"); code != 1 || !strings.Contains(out, "in use") {
		t.Errorf("rename onto a used name: exit %d %s", code, out)
	}
	mustPlace(t, "rename", "office", "Office") // changing case is fine
	mustPlace(t, "forget", "OFFICE")
	if out, code := placeOut(t); out != "mac:"+macOffice+"\n" || code != 1 {
		t.Errorf("after forget: %q exit %d", out, code)
	}
	if !strings.Contains(mustPlace(t, "list"), macOffice) {
		t.Error("forget drops the name, not the learned network")
	}
	if _, code := placeOut(t, "forget", "office"); code != 1 {
		t.Errorf("forgetting twice: exit %d, want 1", code)
	}
	if _, code := placeOut(t, "bogus"); code != 3 {
		t.Errorf("unknown subcommand: exit %d, want 3", code)
	}
}

func TestPlaceJSON(t *testing.T) {
	isolate(t)
	at(t, homeFP())
	mustPlace(t, "save", "home")
	var got map[string]any
	if err := json.Unmarshal([]byte(mustPlace(t, "--json")), &got); err != nil {
		t.Fatal(err)
	}
	if got["place"] != "home" || got["id"] != "mac:"+macHome || got["inferred"] != false || got["lan"] != "192.168.1.0/24" {
		t.Errorf("json: %v", got)
	}
}

// Networks seen before this feature existed are learned from the old runs.
func TestPlaceMigratesOldHistory(t *testing.T) {
	_, db := isolate(t)
	s, err := openHistory(db)
	if err != nil {
		t.Fatal(err)
	}
	all := migrations
	defer func() { migrations = all }()
	s.Close()
	t.Setenv("NETCHECK_DB", db+".v2")
	migrations = all[:2]
	s, err = openHistory(db + ".v2")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"0:11:22:0:0:1", macHome, "gw:10.0.0.1", "none"} {
		if err := s.Exec(store.Stmt{SQL: "INSERT INTO runs(ts, netid, dhcp_domain) VALUES('2026-12-01T10:00:00Z', ?, 'Home')", Args: []any{id}}); err != nil {
			t.Fatal(err)
		}
	}
	s.Close()
	migrations = all
	at(t, homeFP())
	list := mustPlace(t, "list")
	if strings.Count(list, "mac:"+macHome) != 1 || strings.Contains(list, "10.0.0.1") {
		t.Errorf("both spellings of one MAC are one network, weak ones are not learned:\n%s", list)
	}
	mustPlace(t, "save", "home", "--run", "1")
	if out, _ := placeOut(t); out != "home mac:"+macHome+"\n" {
		t.Errorf("old run named: %q", out)
	}
}

// Old runs kept their raw command output, so migration learns the LAN range,
// gateway and devices too, not just the gateway MAC.
func TestPlaceLearnsFromOldRawOutput(t *testing.T) {
	_, db := isolate(t)
	s, err := openHistory(db)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	arp := "? (192.168.1.1) at 0:11:22:0:0:1 on en0 ifscope [ethernet]\n" +
		"? (192.168.1.20) at 0:aa:bb:0:0:1 on en0 ifscope [ethernet]\n? (192.168.1.21) at 0:aa:bb:0:0:2 on en0 ifscope [ethernet]\n"
	old := runRec{TS: time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC), NetID: "0:11:22:0:0:1", Domain: "Home",
		Results: []Result{{Section: "net", Kind: "iface", Name: "en0", Detail: "192.168.1.9/24  mac 02:00:00:00:00:99 private"}}}
	raws := []RawCmd{{Cmd: "arp -an", Out: arp}, {Cmd: "route -n get default", Out: "    gateway: 192.168.1.1\n  interface: en0\n"}}
	if err := s.Exec(runStmts(old, "", "", raws)...); err != nil {
		t.Fatal(err)
	}
	if err := learnOldRuns(s); err != nil {
		t.Fatal(err)
	}
	nets, err := loadNets(s)
	if err != nil || len(nets) != 1 {
		t.Fatalf("nets %+v err %v", nets, err)
	}
	if k := nets[0]; k.LAN != "192.168.1.0/24" || k.GW != "192.168.1.1" || k.Domain != "Home" || k.Runs != 1 ||
		!reflect.DeepEqual(k.Devs, []string{devTV, devNAS}) {
		t.Errorf("learned %+v", k)
	}
}

// fakeWhere installs a netcheck-where plugin in a temp HOME; no test asks for Location.
func fakeWhere(t *testing.T, script string) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	dir := filepath.Join(home, ".config", "netcheck", "libexec")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "netcheck-where"), []byte("#!/bin/sh\n"+script+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
}

func TestPlaceWhere(t *testing.T) {
	isolate(t)
	at(t, homeFP())
	fakeWhere(t, `echo '{"lat":37.76,"lon":-122.41,"acc":65,"ssid":"TestNet"}'`)
	if out := mustPlace(t, "save", "home", "--where"); !strings.Contains(out, "37.76000,-122.41000 ±65m") || !strings.Contains(out, "saved with this network") {
		t.Errorf("save --where: %s", out)
	}
	if out := mustPlace(t, "-v"); !strings.Contains(out, "37.76000,-122.41000") || !strings.Contains(out, "TestNet") {
		t.Errorf("the stored fix shows under -v:\n%s", out)
	}
	if out := mustPlace(t); strings.Contains(out, "37.7") {
		t.Errorf("the simple form stays simple: %q", out)
	}
	mustPlace(t, "save", "home") // saving again keeps the fix
	if out := mustPlace(t, "--json"); !strings.Contains(out, `"lat":37.76`) {
		t.Errorf("json: %s", out)
	}
	// a past run was somewhere else: today's fix must not be attached to it
	if _, code := placeOut(t, "save", "home", "--last", "--where"); code != 3 {
		t.Errorf("--last --where: exit %d, want 3", code)
	}
}

func TestPlaceWhereUnavailable(t *testing.T) {
	isolate(t)
	at(t, homeFP())
	fakeWhere(t, `echo '{"error":"Location is denied"}'; exit 1`)
	if out := mustPlace(t, "save", "home", "--where"); !strings.Contains(out, "saved home") || !strings.Contains(out, "Location is denied") {
		t.Errorf("the name is saved, the missing fix reported: %s", out)
	}
	t.Setenv("HOME", t.TempDir())
	t.Setenv("PATH", "/usr/bin:/bin")
	if out := mustPlace(t, "--where"); !strings.Contains(out, "helper/where/build.sh") {
		t.Errorf("no helper: say how to get it: %s", out)
	}
}

// +NAME is a note on this time, not on the network: the tethering case.
func TestTags(t *testing.T) {
	isolate(t)
	phone := netFP{MAC: "02:00:00:00:00:64", LAN: "172.20.10.0/28", GW: "172.20.10.1"}
	at(t, phone)
	mustPlace(t, "+cafe")
	if out, code := placeOut(t); out != "+cafe mac:"+phone.MAC+"\n" || code != 1 {
		t.Errorf("tagged but unnamed stays exit 1: %q exit %d", out, code)
	}
	mustPlace(t, "save", "phone")
	mustPlace(t, "+train", "+cafe")
	if out := mustPlace(t); out != "phone +cafe +train mac:"+phone.MAC+"\n" {
		t.Errorf("name, fresh tags, ID last: %q", out)
	}
	if out := mustPlace(t, "list"); !strings.Contains(out, "+cafe×2 +train") {
		t.Errorf("list counts tags:\n%s", out)
	}
	// a tag may repeat a place's name on another network: nothing to conflict with
	at(t, homeFP())
	mustPlace(t, "+phone")
	mustPlace(t, "forget", "+CAFE")
	at(t, phone)
	if out := mustPlace(t); strings.Contains(out, "cafe") || !strings.Contains(out, "+train") {
		t.Errorf("after forget: %q", out)
	}
	if _, code := placeOut(t, "forget", "+cafe"); code != 1 {
		t.Errorf("forgetting an unknown tag: exit %d", code)
	}
	for _, bad := range [][]string{{"+"}, {"+a b"}, {"+x", "save", "y"}, {"+x", "--add"}, {"tag"}} {
		if _, code := placeOut(t, bad...); code != 3 {
			t.Errorf("%q: exit %d, want 3", bad, code)
		}
	}
	old := []tagNote{{"new", time.Now()}, {"old", time.Now().Add(-13 * time.Hour)}}
	if got := freshTags(old, time.Now()); !reflect.DeepEqual(got, []string{"new"}) {
		t.Errorf("tags go stale: %v", got)
	}
}

func TestTagRuns(t *testing.T) {
	isolate(t)
	logRun(t, macHome, "192.168.1.9/24", "192.168.1.1", "Home", "")
	logRun(t, macOffice, "10.2.0.9/16", "10.2.0.1", "corp.example", "")
	at(t, netFP{})
	mustPlace(t, "+visit", "--run", "1")
	if out, _ := historyOut(t); strings.Count(out, "+visit") != 1 || !strings.Contains(strings.SplitN(out, "\n", 2)[0], "+visit") {
		t.Errorf("the tag belongs to run 1:\n%s", out)
	}
	if out := mustPlace(t, "list"); !strings.Contains(out, "+visit") {
		t.Errorf("list:\n%s", out)
	}
	if _, code := placeOut(t, "+x"); code != 2 {
		t.Errorf("no network: exit %d, want 2", code)
	}
}
