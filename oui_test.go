package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const nmapPrefixes = `# $Id: $ generated with make-mac-prefixes.pl
00000C Cisco Systems
001788 Philips Lighting BV
E82C6D SmartRG
`

const wiresharkManuf = `# manuf
00:00:0C	Cisco	Cisco Systems, Inc
00:17:88	PhilipsL	Philips Lighting BV
00:1B:C5	IEEERegi	IEEE Registration Authority
00:1B:C5:00:00:00/36	Converg	Converging Systems Inc.
00:1B:C5:00:10:00/36	OpenrbCo	OpenRB.com, Direct SA
`

const ieeeOUI = `OUI/MA-L                                                    Organization
company_id                                                  Organization
                                                            Address

E8-2C-6D   (hex)		SmartRG, Inc.
E82C6D     (base 16)		SmartRG, Inc.
				501 SE Columbia Shores Blvd
`

func TestOUILookupFormats(t *testing.T) {
	for name, db := range map[string]string{"nmap": nmapPrefixes, "manuf": wiresharkManuf} {
		got := ouiLookup(strings.NewReader(db), []string{"00:17:88:00:00:01", "00:00:0c:01:02:03", "aa:bb:cc:00:00:01"})
		if got["00:17:88:00:00:01"] == "" || got["00:00:0c:01:02:03"] == "" || got["aa:bb:cc:00:00:01"] != "" {
			t.Errorf("%s: %v", name, got)
		}
	}
	got := ouiLookup(strings.NewReader(ieeeOUI), []string{"e8:2c:6d:00:00:01"})
	if got["e8:2c:6d:00:00:01"] != "SmartRG, Inc." {
		t.Errorf("ieee: %v", got)
	}
}

func TestOUILongestPrefixWins(t *testing.T) {
	got := ouiLookup(strings.NewReader(wiresharkManuf), []string{"00:1b:c5:00:00:42", "00:1b:c5:00:10:01", "00:1b:c5:ff:00:00"})
	if got["00:1b:c5:00:00:42"] != "Converg" || got["00:1b:c5:00:10:01"] != "OpenrbCo" || got["00:1b:c5:ff:00:00"] != "IEEERegi" {
		t.Errorf("%v", got)
	}
}

func TestOUIFind(t *testing.T) {
	dir := t.TempDir()
	cands := []string{filepath.Join(dir, "a", "oui.txt"), filepath.Join(dir, "manuf"), filepath.Join(dir, "nmap-mac-prefixes")}
	if p := ouiFind(cands); p != "" {
		t.Fatalf("found %q in an empty dir", p)
	}
	if err := os.WriteFile(cands[2], []byte(nmapPrefixes), 0o644); err != nil {
		t.Fatal(err)
	}
	if p := ouiFind(cands); p != cands[2] {
		t.Fatalf("got %q", p)
	}
	if err := os.WriteFile(cands[1], []byte(wiresharkManuf), 0o644); err != nil {
		t.Fatal(err)
	}
	if p := ouiFind(cands); p != cands[1] {
		t.Fatalf("precedence: got %q", p)
	}
}

func TestOUIPaths(t *testing.T) {
	ps := ouiPaths("/home/u", "")
	if ps[0] != "/home/u/.config/netcheck/oui.txt" {
		t.Errorf("first %q", ps[0])
	}
	if ps := ouiPaths("/home/u", "/xdg"); ps[0] != "/xdg/netcheck/oui.txt" {
		t.Errorf("xdg %q", ps[0])
	}
	var manuf, nmap int
	for i, p := range ps {
		if strings.HasSuffix(p, "/manuf") && manuf == 0 {
			manuf = i
		}
		if strings.HasSuffix(p, "/nmap-mac-prefixes") && nmap == 0 {
			nmap = i
		}
	}
	if manuf == 0 || nmap == 0 || manuf > nmap {
		t.Errorf("order: manuf at %d, nmap at %d: %v", manuf, nmap, ps)
	}
}
