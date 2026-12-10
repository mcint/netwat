package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Tiny inline samples of each on-disk format. Real vendor prefixes only; the
// host halves of every MAC in these tests are made up.

const nmapPrefixes = `# $Id: $ generated with make-mac-prefixes.pl
00000C Cisco Systems
001788 Philips Lighting BV
E82C6D SmartRG
8C1F64F Example MA-M
8C1F64F12 Example MA-S
`

// Wireshark 4.x writes truncated keys (00:55:DA:00/28); older releases wrote
// all six octets (00:1B:C5:00:00:00/36). Both appear below.
const wiresharkManuf = `# manuf
00:00:0C	Cisco	Cisco Systems, Inc
00:17:88	PhilipsL	Philips Lighting BV
00:1B:C5	IEEERegi	IEEE Registration Authority
00:1B:C5:00:00:00/36	Converg	Converging Systems Inc.
00:1B:C5:00:10/36	OpenrbCo	OpenRB.com, Direct SA
00:55:DA	IEEERegi	IEEE Registration Authority
00:55:DA:00/28	ShinkoTe	Shinko Technos Co.,Ltd.
E8:2C:6D	SmartRG	SmartRG, Inc.
`

const ieeeOUI = `OUI/MA-L                                                    Organization
company_id                                                  Organization
                                                            Address

E8-2C-6D   (hex)		SmartRG, Inc.
E82C6D     (base 16)		SmartRG, Inc.
				501 SE Columbia Shores Blvd
				Vancouver  WA  98661
				US

00-17-88   (hex)		Philips Lighting BV
001788     (base 16)		Philips Lighting BV
				High Tech Campus 45
				Eindhoven     5656 AE
				NL
`

// arp-scan's ieee-oui.txt: <hex prefix of 2..12 digits><TAB><vendor>.
const arpScanOUI = `# ieee-oui.txt -- IEEE Ethernet OUI-Vendor mapping file for arp-scan
#
# <MAC-Prefix><TAB><Vendor>
000000	XEROX CORPORATION
001788	Philips Lighting BV
E82C6D	SmartRG, Inc.
8C1F64	IEEE Registration Authority
8C1F64F12	Example MA-S
`

func TestOUILookupFormats(t *testing.T) {
	macs := []string{"00:17:88:00:00:01", "e8:2c:6d:00:00:01", "aa:bb:cc:00:00:01"}
	for name, tc := range map[string]struct {
		db, philips, smartrg string
	}{
		"nmap":     {nmapPrefixes, "Philips Lighting BV", "SmartRG"},
		"manuf":    {wiresharkManuf, "PhilipsL", "SmartRG"},
		"ieee":     {ieeeOUI, "Philips Lighting BV", "SmartRG, Inc."},
		"arp-scan": {arpScanOUI, "Philips Lighting BV", "SmartRG, Inc."},
	} {
		got := ouiLookup(strings.NewReader(tc.db), macs)
		if got["00:17:88:00:00:01"] != tc.philips || got["e8:2c:6d:00:00:01"] != tc.smartrg || got["aa:bb:cc:00:00:01"] != "" {
			t.Errorf("%s: %q", name, got)
		}
	}
}

func TestOUICount(t *testing.T) {
	for name, tc := range map[string]struct {
		db string
		n  int
	}{
		"nmap":     {nmapPrefixes, 5},
		"manuf":    {wiresharkManuf, 8},
		"ieee":     {ieeeOUI, 2}, // (base 16) lines repeat the (hex) ones
		"arp-scan": {arpScanOUI, 5},
		"empty":    {"# nothing\n\n", 0},
		"html":     {"<!DOCTYPE html>\n<html><body>Not Found</body></html>\n", 0},
	} {
		if n := ouiCount(strings.NewReader(tc.db)); n != tc.n {
			t.Errorf("%s: %d entries, want %d", name, n, tc.n)
		}
	}
}

func TestOUILongestPrefixWins(t *testing.T) {
	macs := []string{
		"00:1b:c5:00:00:42", // /36 (six-octet key)
		"00:1b:c5:00:10:01", // /36 (truncated key)
		"00:1b:c5:ff:00:00", // falls back to the /24
		"00:55:da:01:00:00", // /28
		"00:55:da:10:00:00", // outside the /28: the /24
	}
	got := ouiLookup(strings.NewReader(wiresharkManuf), macs)
	want := []string{"Converg", "OpenrbCo", "IEEERegi", "ShinkoTe", "IEEERegi"}
	for i, m := range macs {
		if got[m] != want[i] {
			t.Errorf("%s: %q, want %q", m, got[m], want[i])
		}
	}
	// the same with the longer prefix listed first: order must not matter
	lines := strings.Split(strings.TrimSpace(wiresharkManuf), "\n")
	for i, j := 0, len(lines)-1; i < j; i, j = i+1, j-1 {
		lines[i], lines[j] = lines[j], lines[i]
	}
	if got := ouiLookup(strings.NewReader(strings.Join(lines, "\n")), macs[:1]); got[macs[0]] != "Converg" {
		t.Errorf("reversed: %q", got)
	}
	// nmap and arp-scan carry MA-M (7 digits) and MA-S (9 digits) too
	for name, db := range map[string]string{"nmap": nmapPrefixes, "arp-scan": arpScanOUI} {
		if got := ouiLookup(strings.NewReader(db), []string{"8c:1f:64:f1:20:01"}); got["8c:1f:64:f1:20:01"] != "Example MA-S" {
			t.Errorf("%s MA-S: %q", name, got)
		}
	}
}

// fakeOUIRoots points the brew and Linux search roots into a temp dir.
func fakeOUIRoots(t *testing.T, dir string) {
	t.Helper()
	brew, linux := ouiBrewRoots, ouiLinuxFiles
	t.Cleanup(func() { ouiBrewRoots, ouiLinuxFiles = brew, linux })
	ouiBrewRoots = []string{filepath.Join(dir, "opt-homebrew"), filepath.Join(dir, "usr-local")}
	ouiLinuxFiles = []string{filepath.Join(dir, "usr-share", "ieee-data", "oui.txt"), filepath.Join(dir, "usr-share", "nmap", "nmap-mac-prefixes")}
}

func envMap(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func TestOUIPathsOrder(t *testing.T) {
	dir := t.TempDir()
	fakeOUIRoots(t, dir)
	env := map[string]string{"NETCHECK_OUI": "/x/custom.txt"}
	ps := ouiPaths(envMap(env), "/home/u")
	want := []string{
		"/x/custom.txt",
		"/home/u/.config/netcheck/oui.txt",
		"/home/u/.cache/netcheck/manuf",
		filepath.Join(dir, "opt-homebrew", "share", "wireshark", "manuf"),
		filepath.Join(dir, "opt-homebrew", "share", "arp-scan", "ieee-oui.txt"),
		filepath.Join(dir, "opt-homebrew", "share", "nmap", "nmap-mac-prefixes"),
		filepath.Join(dir, "usr-local", "share", "wireshark", "manuf"),
		filepath.Join(dir, "usr-local", "share", "arp-scan", "ieee-oui.txt"),
		filepath.Join(dir, "usr-local", "share", "nmap", "nmap-mac-prefixes"),
		filepath.Join(dir, "usr-share", "ieee-data", "oui.txt"),
		filepath.Join(dir, "usr-share", "nmap", "nmap-mac-prefixes"),
	}
	if strings.Join(ps, "\n") != strings.Join(want, "\n") {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(ps, "\n"), strings.Join(want, "\n"))
	}
	// XDG overrides move the config and cache entries; no NETCHECK_OUI, no entry
	ps = ouiPaths(envMap(map[string]string{"XDG_CONFIG_HOME": "/xc", "XDG_CACHE_HOME": "/xk"}), "/home/u")
	if ps[0] != "/xc/netcheck/oui.txt" || ps[1] != "/xk/netcheck/manuf" {
		t.Errorf("xdg: %v", ps[:2])
	}
}

func TestOUIDefaultLinuxFiles(t *testing.T) {
	want := []string{"/usr/share/ieee-data/oui.txt", "/usr/share/hwdata/oui.txt", "/usr/share/misc/oui.txt", "/usr/share/arp-scan/ieee-oui.txt", "/usr/share/nmap/nmap-mac-prefixes"}
	if strings.Join(ouiLinuxFiles, " ") != strings.Join(want, " ") {
		t.Errorf("%v", ouiLinuxFiles)
	}
	if len(ouiBrewRoots) < 2 || ouiBrewRoots[0] != "/opt/homebrew" || ouiBrewRoots[1] != "/usr/local" {
		t.Errorf("%v", ouiBrewRoots)
	}
}

func TestOUISearchPrecedence(t *testing.T) {
	dir := t.TempDir()
	fakeOUIRoots(t, dir)
	home := filepath.Join(dir, "home")
	env := map[string]string{"NETCHECK_OUI": filepath.Join(dir, "custom.txt")}
	write := func(p, s string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	find := func() string { return ouiFind(ouiPaths(envMap(env), home)) }
	if p := find(); p != "" {
		t.Fatalf("found %q in an empty tree", p)
	}
	// lowest first: each new file must take over
	steps := []string{
		ouiLinuxFiles[1],
		ouiLinuxFiles[0],
		filepath.Join(dir, "usr-local", "share", "nmap", "nmap-mac-prefixes"),
		filepath.Join(dir, "opt-homebrew", "share", "nmap", "nmap-mac-prefixes"),
		filepath.Join(dir, "opt-homebrew", "share", "arp-scan", "ieee-oui.txt"),
		filepath.Join(dir, "opt-homebrew", "share", "wireshark", "manuf"),
		filepath.Join(home, ".cache", "netcheck", "manuf"),
		filepath.Join(home, ".config", "netcheck", "oui.txt"),
		env["NETCHECK_OUI"],
	}
	for _, p := range steps {
		write(p, nmapPrefixes)
		if got := find(); got != p {
			t.Fatalf("after writing %s, found %s", p, got)
		}
	}
	// a directory is not a database
	if err := os.Remove(env["NETCHECK_OUI"]); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(env["NETCHECK_OUI"], 0o755); err != nil {
		t.Fatal(err)
	}
	if got := find(); got != steps[len(steps)-2] {
		t.Errorf("dir taken: %s", got)
	}
}

func TestOUIVendorsFrom(t *testing.T) {
	dir := t.TempDir()
	fakeOUIRoots(t, dir)
	home := filepath.Join(dir, "home")
	env := envMap(nil)
	v, db := ouiVendorsFrom(ouiPaths(env, home), []string{"e8:2c:6d:00:00:01"})
	if v != nil || db != "" {
		t.Errorf("no db: %v %q", v, db)
	}
	p := ouiCachePath(env, home)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(wiresharkManuf), 0o644); err != nil {
		t.Fatal(err)
	}
	v, db = ouiVendorsFrom(ouiPaths(env, home), []string{"e8:2c:6d:00:00:01"})
	if v["e8:2c:6d:00:00:01"] != "SmartRG" || db != p {
		t.Errorf("cache: %v %q", v, db)
	}
}

// BenchmarkOUILookup: one pass over a manuf-sized file (set NETCHECK_OUI_BENCH
// to a real database to measure that instead).
func BenchmarkOUILookup(b *testing.B) {
	var db []byte
	if p := os.Getenv("NETCHECK_OUI_BENCH"); p != "" {
		var err error
		if db, err = os.ReadFile(p); err != nil {
			b.Fatal(err)
		}
	} else {
		var sb strings.Builder
		for i := 0; i < 55000; i++ {
			fmt.Fprintf(&sb, "%02X:%02X:%02X\tVendor%d\tVendor %d, Inc.\n", (i>>16)&0xfc, (i>>8)&0xff, i&0xff, i, i)
		}
		db = []byte(sb.String())
	}
	macs := []string{"e8:2c:6d:00:00:01", "00:17:88:00:00:01", "00:1b:c5:00:00:42"}
	b.SetBytes(int64(len(db)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ouiLookup(bytes.NewReader(db), macs)
	}
}
