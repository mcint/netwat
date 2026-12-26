package oui

// OUI vendor lookup without an embedded table: scan the first database found
// on disk (search order in Paths, per docs/specs/cli.md § arp). Formats
// understood, one entry per line, any prefix length from 1 to 6 octets:
//   manuf     00:1B:C5<TAB>Short<TAB>Long name   (also 00:1B:C5:00:10/36)
//   IEEE      E8-2C-6D   (hex)<TABS>SmartRG, Inc.
//   arp-scan  E82C6D<TAB>SmartRG, Inc.
//   nmap      E82C6D SmartRG
// Only the MACs asked for are kept, so a 50k-line file costs one pass.

import (
	"bufio"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// The roots and files outside $HOME, as vars so tests can point them at a
// temp dir. Brew prefixes are checked directly: no `brew --prefix` exec.
var (
	BrewRoots  = []string{"/opt/homebrew", "/usr/local", "/home/linuxbrew/.linuxbrew"}
	LinuxFiles = []string{
		"/usr/share/ieee-data/oui.txt",
		"/usr/share/hwdata/oui.txt",
		"/usr/share/misc/oui.txt",
		"/usr/share/arp-scan/ieee-oui.txt",
		"/usr/share/nmap/nmap-mac-prefixes",
	}
)

// CachePath: where `netcheck oui update` writes.
func CachePath(getenv func(string) string, home string) string {
	base := getenv("XDG_CACHE_HOME")
	if base == "" {
		base = filepath.Join(home, ".cache")
	}
	return filepath.Join(base, "netcheck", "manuf")
}

// Paths: every candidate database, highest precedence first.
func Paths(getenv func(string) string, home string) []string {
	var ps []string
	if p := getenv("NETCHECK_OUI"); p != "" {
		ps = append(ps, p)
	}
	cfg := getenv("XDG_CONFIG_HOME")
	if cfg == "" {
		cfg = filepath.Join(home, ".config")
	}
	ps = append(ps, filepath.Join(cfg, "netcheck", "oui.txt"), CachePath(getenv, home))
	for _, pre := range BrewRoots {
		ps = append(ps,
			filepath.Join(pre, "share", "wireshark", "manuf"),
			filepath.Join(pre, "share", "arp-scan", "ieee-oui.txt"),
			filepath.Join(pre, "share", "nmap", "nmap-mac-prefixes"))
	}
	return append(ps, LinuxFiles...)
}

// Find: the first candidate that is a readable regular file.
func Find(cands []string) string {
	for _, p := range cands {
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() {
			return p
		}
	}
	return ""
}

// Vendors looks the MACs up in the first database found. db is the file
// used, "" when there is none (and then vendors is nil).
func Vendors(macs []string) (vendors map[string]string, db string) {
	if len(macs) == 0 {
		return nil, ""
	}
	home, _ := os.UserHomeDir()
	return VendorsFrom(Paths(os.Getenv, home), macs)
}

func VendorsFrom(cands, macs []string) (map[string]string, string) {
	p := Find(cands)
	if p == "" {
		return nil, ""
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, ""
	}
	defer f.Close()
	return ouiLookup(f, macs), p
}

// ouiScan calls fn for every entry in a database.
func ouiScan(r io.Reader, fn func(prefix uint64, plen int, vendor string)) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if line == "" || line[0] == '#' || line[0] == ' ' || line[0] == '\t' {
			continue
		}
		if prefix, plen, vendor, ok := ouiEntry(line); ok {
			fn(prefix, plen, vendor)
		}
	}
}

// Count: the number of entries a database holds.
func Count(r io.Reader) int {
	n := 0
	ouiScan(r, func(uint64, int, string) { n++ })
	return n
}

// ouiLookup maps each MAC to the vendor of its longest matching prefix.
func ouiLookup(r io.Reader, macs []string) map[string]string {
	type want struct {
		mac  string
		bits uint64 // the MAC as a 48-bit number
		best int    // prefix length of the best match so far
	}
	var ws []*want
	for _, m := range macs {
		if b, ok := macBits(m); ok {
			ws = append(ws, &want{mac: m, bits: b})
		}
	}
	out := map[string]string{}
	ouiScan(r, func(prefix uint64, plen int, vendor string) {
		for _, w := range ws {
			if plen > w.best && w.bits>>(48-plen) == prefix>>(48-plen) {
				w.best, out[w.mac] = plen, vendor
			}
		}
	})
	return out
}

// ouiEntry parses one database line into a 48-bit prefix, its length and a
// vendor. IEEE "(base 16)" lines repeat the "(hex)" line above them and are
// skipped, so that counts are right.
func ouiEntry(line string) (prefix uint64, plen int, vendor string, ok bool) {
	var key, rest string
	if k, r, found := strings.Cut(line, "\t"); found && !strings.Contains(line, "(hex)") && !strings.Contains(line, "(base 16)") {
		// manuf: key<TAB>short[<TAB>long]; arp-scan: key<TAB>vendor
		key = strings.TrimSpace(k) // Wireshark 5.x pads the columns
		rest, _, _ = strings.Cut(r, "\t")
		rest = strings.TrimSpace(rest)
	} else {
		if strings.Contains(line, "(base 16)") {
			return 0, 0, "", false
		}
		k, r, found := strings.Cut(strings.TrimSpace(line), " ")
		if !found {
			return 0, 0, "", false
		}
		key, rest = k, strings.TrimSpace(r)
		rest = strings.TrimSpace(strings.TrimPrefix(rest, "(hex)"))
	}
	if rest == "" {
		return 0, 0, "", false
	}
	plen = -1
	if k, bits, found := strings.Cut(key, "/"); found {
		n, err := strconv.Atoi(bits)
		if err != nil || n <= 0 || n > 48 {
			return 0, 0, "", false
		}
		key, plen = k, n
	}
	var hex [12]byte
	nh := 0
	for i := 0; i < len(key); i++ {
		switch c := key[i]; {
		case c == ':' || c == '-' || c == '.':
		case nh == len(hex):
			return 0, 0, "", false
		default:
			hex[nh] = c
			nh++
		}
	}
	if nh < 2 {
		return 0, 0, "", false
	}
	v, err := strconv.ParseUint(string(hex[:nh]), 16, 64)
	if err != nil {
		return 0, 0, "", false
	}
	if plen < 0 {
		plen = nh * 4
	}
	return v << (48 - nh*4), plen, rest, true
}

func macBits(mac string) (uint64, bool) {
	h := strings.ReplaceAll(NormMAC(mac), ":", "")
	if len(h) != 12 {
		return 0, false
	}
	v, err := strconv.ParseUint(h, 16, 64)
	return v, err == nil
}

// macOUI: the first three octets of a MAC, "e8:2c:6d".
func Prefix(mac string) string {
	m := NormMAC(mac)
	if len(m) < 8 {
		return m
	}
	return m[:8]
}

func macFirstOctet(mac string) (byte, bool) {
	v, ok := macBits(mac)
	return byte(v >> 40), ok
}

// macLocal: the locally-administered bit, set on randomised "private" addresses.
func MACLocal(mac string) bool { b, ok := macFirstOctet(mac); return ok && b&0x02 != 0 }

func MACMulticast(mac string) bool { b, ok := macFirstOctet(mac); return ok && b&0x01 != 0 }

// normMAC: lowercase, two hex digits per octet ("2:0:0:0:0:1" → "02:00:00:00:00:01").
// Anything that isn't six octets passes through unchanged.
func NormMAC(s string) string {
	p := strings.Split(strings.ToLower(strings.TrimSpace(s)), ":")
	if len(p) != 6 {
		return strings.TrimSpace(s)
	}
	for i, o := range p {
		if len(o) == 0 || len(o) > 2 {
			return strings.TrimSpace(s)
		}
		if _, err := strconv.ParseUint(o, 16, 8); err != nil {
			return strings.TrimSpace(s)
		}
		if len(o) == 1 {
			p[i] = "0" + o
		}
	}
	return strings.Join(p, ":")
}
