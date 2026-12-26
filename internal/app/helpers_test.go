package app

// Small copies of the leaf packages' test helpers: test code can't be imported.

import (
	"encoding/hex"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mcint/netcheck/internal/oui"
)

// Record types beyond A/AAAA (docs/specs/cli.md § Probe filters, Phase
// parameters): each fixture is a hand-built answer to a query for
// example.com, its rdata decoded into the row's short summary.
const exQ = `07 6578616d706c65 03 636f6d 00`

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.Join(strings.Fields(s), ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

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

// fakeOUIRoots points the brew and Linux search roots into a temp dir.
func fakeOUIRoots(t *testing.T, dir string) {
	t.Helper()
	brew, linux := oui.BrewRoots, oui.LinuxFiles
	t.Cleanup(func() { oui.BrewRoots, oui.LinuxFiles = brew, linux })
	oui.BrewRoots = []string{filepath.Join(dir, "opt-homebrew"), filepath.Join(dir, "usr-local")}
	oui.LinuxFiles = []string{filepath.Join(dir, "usr-share", "ieee-data", "oui.txt"), filepath.Join(dir, "usr-share", "nmap", "nmap-mac-prefixes")}
}

func envMap(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
