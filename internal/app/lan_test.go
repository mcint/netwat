package app

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mcint/netcheck/internal/dnswire"
	"github.com/mcint/netcheck/internal/store"
)

const lanArpNow = `? (192.168.42.1) at e8:2c:6d:0:0:1 on en0 ifscope [ethernet]
? (192.168.42.5) at 0:17:88:0:0:1 on en0 ifscope [ethernet]
? (192.168.42.9) at (incomplete) on en0 ifscope [ethernet]
? (192.168.42.20) at 2:0:0:0:0:1 on en0 ifscope permanent [ethernet]
? (192.168.42.255) at ff:ff:ff:ff:ff:ff on en0 ifscope [ethernet]
? (10.9.0.4) at 0:17:88:0:0:9 on bridge0 ifscope [bridge]
`
const lanNdpNow = `Neighbor                                Linklayer Address  Netif Expire    St Flgs Prbs
fe80::1%en0                             e8:2c:6d:0:0:1     en0 23h59m58s  S  R
fe80::9%bridge0                         0:17:88:0:0:9      bridge0 23h59m58s  S
`

func lanNet() *NetInfo {
	return &NetInfo{GW4: "192.168.42.1", GW4If: "en0", GWMAC: "e8:2c:6d:00:00:01",
		Ifaces: []Iface{{Name: "en0", Addrs: []string{"192.168.42.20/24"}, MAC: net.HardwareAddr{2, 0, 0, 0, 0, 1}}},
		DHCP:   &DHCP{Iface: "en0", Domain: "Home", Server: "192.168.42.1", Router: "192.168.42.1", DNS: []string{"192.168.42.1", "9.9.9.9"}}}
}

// lanSetup fakes the local tables and a history with one old device.
func lanSetup(t *testing.T, named bool) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("NETCHECK_DB", filepath.Join(dir, "h.db"))
	t.Setenv("NETCHECK_LOG_FILE", filepath.Join(dir, "none.jsonl"))
	oldScan, oldAsk, oldPoke, oldGap := lanScan, lanAsk, lanPoke, lanGap
	t.Cleanup(func() { lanScan, lanAsk, lanPoke, lanGap = oldScan, oldAsk, oldPoke, oldGap })
	lanGap = 0
	lanScan = func(context.Context) (*NetInfo, []neigh) {
		return lanNet(), append(parseArpDarwin(lanArpNow), parseNdpDarwin(lanNdpNow)...)
	}
	lanAsk = func(context.Context, string, string, string, uint16, uint16) (*dnswire.Msg, error) {
		t.Error("a passive listing sent a DNS query")
		return nil, errors.New("no")
	}
	lanPoke = func(string) { t.Error("a passive listing sent a datagram") }

	s, err := openHistory(dbPath())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	fp := netFP{MAC: "e8:2c:6d:00:00:01", GW: "192.168.42.1", LAN: "192.168.42.0/24"}
	old := "? (192.168.42.7) at 0:17:88:0:0:7 on en0 ifscope [ethernet]\n? (192.168.42.5) at 0:17:88:0:0:1 on en0 ifscope [ethernet]\n"
	ago := func(d time.Duration) string { return time.Now().Add(-d).Format(time.RFC3339Nano) }
	st := learnStmts(fp, time.Now(), 1)
	for i, d := range []time.Duration{72 * time.Hour, 48 * time.Hour} {
		st = append(st, store.Stmt{SQL: "INSERT INTO runs(id, ts, net) VALUES(?, ?, ?)", Args: []any{i + 1, ago(d), fp.id()}},
			store.Stmt{SQL: "INSERT INTO run_raw(run_id, cmd, sha) VALUES(?, 'arp -an', 'x')", Args: []any{i + 1}})
	}
	st = append(st, store.Stmt{SQL: "INSERT INTO raw(sha, out) VALUES('x', ?)", Args: []any{old}})
	if named {
		st = append(st, store.Stmt{SQL: "UPDATE nets SET place = 'home'"})
	}
	if err := s.Exec(st...); err != nil {
		t.Fatal(err)
	}
}

func lanRun(args ...string) (string, int) {
	var b strings.Builder
	code := lanCmd(&b, args)
	return b.String(), code
}

func TestLanPassive(t *testing.T) {
	lanSetup(t, true)
	out, code := lanRun()
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	for _, want := range []string{"192.168.42.0/24", "home", "192.168.42.1 ", "gateway", "192.168.42.5", "arp,log", "1 older", "1 didn't answer"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	for _, no := range []string{"10.9.0.4", "192.168.42.7", "192.168.42.20", "ff:ff", "fe80::9"} {
		if strings.Contains(out, no) {
			t.Errorf("unexpected %q in\n%s", no, out)
		}
	}
	if n := strings.Count(out, " e8:2c:6d:00:00:01 "); n != 1 {
		t.Errorf("gateway listed %d times: v4 and v6 should merge\n%s", n, out)
	}
}

func TestLanHistory(t *testing.T) {
	lanSetup(t, true)
	for _, args := range [][]string{{"--all"}, {"--since", "4d"}, {"--net", "HOME", "--all"}} {
		out, code := lanRun(args...)
		if code != 0 || !strings.Contains(out, "192.168.42.7") {
			t.Errorf("%v: exit %d\n%s", args, code, out)
		}
	}
	if out, _ := lanRun("--net", "home", "--all"); !strings.Contains(out, "0 in the table now") || strings.Contains(out, "arp,") {
		t.Errorf("--net must not mix in the current tables\n%s", out)
	}
	if out, code := lanRun("--net", "nowhere"); code != 1 {
		t.Errorf("unknown network: exit %d %s", code, out)
	}
}

func TestLanUsage(t *testing.T) {
	lanSetup(t, true)
	for _, args := range [][]string{{"bogus"}, {"--since", "soon"}, {"--net", "home", "--sweep"}, {"--net", "home", "--names"}, {"dns", "--net", "home"}, {"--since", "-1h"}} {
		if out, code := lanRun(args...); code != 3 {
			t.Errorf("%v: exit %d %s", args, code, out)
		}
	}
}

func TestLanSweep(t *testing.T) {
	lanSetup(t, false)
	if out, code := lanRun("--sweep"); code != 1 || !strings.Contains(out, "place save") {
		t.Errorf("unnamed network: exit %d %s", code, out)
	}
	var hit []string
	lanPoke = func(ip string) { hit = append(hit, ip) }
	if out, code := lanRun("--sweep", "--force"); code != 0 {
		t.Fatalf("exit %d %s", code, out)
	}
	if len(hit) != 253 || hit[0] != "192.168.42.1" || hit[252] != "192.168.42.254" { // not .0, .255 or our own .20
		t.Errorf("%d addresses, %v … ", len(hit), hit[:3])
	}
}

func TestSweepTargets(t *testing.T) {
	for _, c := range []struct {
		lan string
		n   int
		ok  bool
	}{{"192.168.1.0/30", 2, true}, {"10.0.0.0/22", 1022, true}, {"10.0.0.0/21", 0, false}, {"8.8.8.0/24", 0, false}, {"", 0, false}} {
		got, err := sweepTargets(c.lan, nil)
		if len(got) != c.n || (err == nil) != c.ok {
			t.Errorf("%s: %d %v", c.lan, len(got), err)
		}
	}
}

func ptrMsg(name, target string) *dnswire.Msg {
	return &dnswire.Msg{QR: true, Answers: []dnswire.RR{{Name: name + ".", Type: dnswire.TypePTR, Section: 1, Target: target}}}
}

func TestLanDNS(t *testing.T) {
	lanSetup(t, true)
	asked := map[string]bool{}
	lanAsk = func(_ context.Context, network, server, name string, qt, qc uint16) (*dnswire.Msg, error) {
		asked[server] = true
		switch {
		case qt == dnswire.TypePTR && strings.HasPrefix(name, "5."):
			return ptrMsg(name, "bulb.home."), nil
		case qc == dnswire.ClassCH:
			return &dnswire.Msg{QR: true, Answers: []dnswire.RR{{Type: dnswire.TypeTXT, Section: 1, TXT: []string{"dnsmasq-2.90\x1b[31m"}}}}, nil
		}
		return &dnswire.Msg{QR: true, RCode: 3}, nil
	}
	out, code := lanRun("dns")
	if code != 0 {
		t.Fatalf("exit %d %s", code, out)
	}
	for _, want := range []string{"dnsmasq-2.90", "bulb.home", "9.9.9.9", "skipped", "NXDOMAIN"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	if strings.Contains(out, "\x1b") {
		t.Error("server text reached the terminal unescaped")
	}
	if asked["9.9.9.9"] || len(asked) != 1 {
		t.Errorf("asked %v: only LAN servers may be asked", asked)
	}
	if out, _ := lanRun("--names"); !strings.Contains(out, "bulb.home") || !strings.Contains(out, "ptr") {
		t.Errorf("--names:\n%s", out)
	}
}

func TestLanNamesGiveUp(t *testing.T) {
	n := 0
	oldAsk, oldGap := lanAsk, lanGap
	defer func() { lanAsk, lanGap = oldAsk, oldGap }()
	lanGap = 0
	lanAsk = func(context.Context, string, string, string, uint16, uint16) (*dnswire.Msg, error) {
		n++
		return nil, context.DeadlineExceeded
	}
	names, note := lanNames(context.Background(), "192.168.42.1", []string{"192.168.42.2", "192.168.42.3", "192.168.42.4", "192.168.42.5", "192.168.42.6"})
	if n != 3 || len(names) != 0 || !strings.Contains(note, "stopped") {
		t.Errorf("%d queries, %v, %q", n, names, note)
	}
}

func TestParseSince(t *testing.T) {
	for in, want := range map[string]time.Duration{"7d": 7 * 24 * time.Hour, "90m": 90 * time.Minute, "1.5h": 90 * time.Minute} {
		if got, err := parseSince(in); err != nil || got != want {
			t.Errorf("%s: %v %v", in, got, err)
		}
	}
	for _, in := range []string{"", "d", "-1d", "0h", "x", "NaNd", "1e300d"} {
		if _, err := parseSince(in); err == nil {
			t.Errorf("%q accepted", in)
		}
	}
}
