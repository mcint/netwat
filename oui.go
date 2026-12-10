package main

// OUI vendor lookup without an embedded table: scan whichever database is on
// disk, in order: ~/.config/netcheck/oui.txt (any format below), Wireshark's
// manuf, nmap's nmap-mac-prefixes. Formats understood, one entry per line:
//   nmap      E82C6D SmartRG
//   manuf     00:1B:C5<TAB>Short<TAB>Long name   (also 00:1B:C5:00:00:00/36)
//   IEEE      E8-2C-6D   (hex)<TABS>SmartRG, Inc.
// Only the MACs asked for are kept, so a 50k-line file costs one pass.

import (
	"bufio"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func ouiPaths(home, xdgConfig string) []string {
	cfg := filepath.Join(home, ".config")
	if xdgConfig != "" {
		cfg = xdgConfig
	}
	ps := []string{filepath.Join(cfg, "netcheck", "oui.txt")}
	for _, pre := range []string{"/opt/homebrew", "/usr/local", "/home/linuxbrew/.linuxbrew", "/usr"} {
		ps = append(ps, filepath.Join(pre, "share", "wireshark", "manuf"))
	}
	ps = append(ps, "/Applications/Wireshark.app/Contents/Resources/share/wireshark/manuf")
	for _, pre := range []string{"/opt/homebrew", "/usr/local", "/home/linuxbrew/.linuxbrew", "/usr"} {
		ps = append(ps, filepath.Join(pre, "share", "nmap", "nmap-mac-prefixes"))
	}
	return ps
}

// ouiFind: the first candidate that is a readable regular file.
func ouiFind(cands []string) string {
	for _, p := range cands {
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() {
			return p
		}
	}
	return ""
}

// ouiVendors looks the MACs up in the first database found; nil if none is.
func ouiVendors(macs []string) map[string]string {
	if len(macs) == 0 {
		return nil
	}
	home, _ := os.UserHomeDir()
	p := ouiFind(ouiPaths(home, os.Getenv("XDG_CONFIG_HOME")))
	if p == "" {
		return nil
	}
	f, err := os.Open(p)
	if err != nil {
		return nil
	}
	defer f.Close()
	return ouiLookup(f, macs)
}

// ouiLookup maps each MAC to the vendor of its longest matching prefix.
func ouiLookup(r io.Reader, macs []string) map[string]string {
	type want struct {
		bits uint64 // the MAC as a 48-bit number
		best int    // prefix length of the best match so far
	}
	ws := map[string]*want{}
	for _, m := range macs {
		if b, ok := macBits(m); ok {
			ws[m] = &want{bits: b}
		}
	}
	out := map[string]string{}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if line == "" || line[0] == '#' || line[0] == ' ' || line[0] == '\t' {
			continue
		}
		prefix, plen, vendor, ok := ouiEntry(line)
		if !ok {
			continue
		}
		for m, w := range ws {
			if plen > w.best && w.bits>>(48-plen) == prefix>>(48-plen) {
				w.best, out[m] = plen, vendor
			}
		}
	}
	return out
}

// ouiEntry parses one database line into a 48-bit prefix, its length and a vendor.
func ouiEntry(line string) (prefix uint64, plen int, vendor string, ok bool) {
	var key, rest string
	if strings.Contains(line, "\t") && !strings.Contains(line, "(hex)") && !strings.Contains(line, "(base 16)") {
		// manuf: key<TAB>short[<TAB>long]
		f := strings.Split(line, "\t")
		key, rest = f[0], strings.TrimSpace(f[1])
	} else {
		k, r, found := strings.Cut(strings.TrimSpace(line), " ")
		if !found {
			return 0, 0, "", false
		}
		key, rest = k, strings.TrimSpace(r)
		rest = strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(rest, "(hex)"), "(base 16)"))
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
	hex := strings.NewReplacer(":", "", "-", "", ".", "").Replace(key)
	if len(hex) < 6 || len(hex) > 12 {
		return 0, 0, "", false
	}
	v, err := strconv.ParseUint(hex, 16, 64)
	if err != nil {
		return 0, 0, "", false
	}
	if plen < 0 {
		plen = len(hex) * 4
	}
	return v << (48 - len(hex)*4), plen, rest, true
}

func macBits(mac string) (uint64, bool) {
	h := strings.ReplaceAll(normMAC(mac), ":", "")
	if len(h) != 12 {
		return 0, false
	}
	v, err := strconv.ParseUint(h, 16, 64)
	return v, err == nil
}

func macFirstOctet(mac string) (byte, bool) {
	v, ok := macBits(mac)
	return byte(v >> 40), ok
}

// macLocal: the locally-administered bit, set on randomised "private" addresses.
func macLocal(mac string) bool { b, ok := macFirstOctet(mac); return ok && b&0x02 != 0 }

func macMulticast(mac string) bool { b, ok := macFirstOctet(mac); return ok && b&0x01 != 0 }
