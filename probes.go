package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// target: a public destination; the sets live in profile.go.
type target struct{ label, ip, fam string }

const slowDNS = 300.0 // ms

// ---------------------------------------------------------------- reach

func (r *Runner) reach(ctx context.Context) {
	for _, t := range r.o.profile().Reach { // -4 already applied
		t := t
		r.spawnIn("reach", func() { r.tcp(ctx, "internet", t) })
		r.spawnIn("reach", func() { r.ping(ctx, "internet", t) })
	}
	r.spawnIn("reach", func() { r.captive(ctx) })
}

func (r *Runner) tcp(ctx context.Context, class string, t target) {
	addr := net.JoinHostPort(t.ip, "443")
	cctx, cancel := context.WithTimeout(ctx, r.o.Timeout)
	defer cancel()
	t0 := time.Now()
	c, err := (&net.Dialer{}).DialContext(cctx, "tcp", addr)
	x := Result{Section: "reach", Kind: "tcp", Class: class, Fam: t.fam,
		Name: "tcp" + v6s(t.fam) + " " + t.label, Target: addr, MS: ms(time.Since(t0))}
	x.Cmd = hintFor(runtime.GOOS, x, "")
	if err != nil {
		x.Status, x.Detail, x.MS = Fail, addr+"  "+shortErr(cctx, err), 0
		if strings.Contains(err.Error(), "address family not supported") {
			x.Status, x.Detail = Skip, "no IPv"+t.fam+" stack on this host"
		}
	} else {
		c.Close()
		x.Status, x.Detail = OK, addr
	}
	r.emit(x)
}

var rttRe = regexp.MustCompile(`time[=<]\s*([\d.]+)\s*ms`)

func (r *Runner) ping(ctx context.Context, class string, t target) {
	secs := int(math.Ceil(r.o.Timeout.Seconds()))
	if secs < 1 {
		secs = 1
	}
	argv := pingArgv(t.ip, t.fam == "6", secs)
	x := Result{Section: "reach", Kind: "icmp", Class: class, Fam: t.fam,
		Name: "icmp" + v6s(t.fam) + " " + t.label, Target: t.ip}
	x.Cmd = hintFor(runtime.GOOS, x, "")
	if _, err := exec.LookPath(argv[0]); err != nil {
		x.Status, x.Detail = Skip, "no "+argv[0]
		r.emit(x)
		return
	}
	cctx, cancel := context.WithTimeout(ctx, r.o.Timeout+300*time.Millisecond)
	defer cancel()
	out, err := exec.CommandContext(cctx, argv[0], argv[1:]...).CombinedOutput()
	m := rttRe.FindSubmatch(out)
	switch {
	case err == nil && m != nil:
		x.Status, x.Detail = OK, t.ip
		x.MS, _ = strconv.ParseFloat(string(m[1]), 64)
	case cctx.Err() != nil:
		x.Status, x.Detail = Fail, t.ip+"  timeout"
	default:
		x.Status, x.Detail = Fail, t.ip+"  "+lastLine(string(out), "no reply")
	}
	r.emit(x)
}

func (r *Runner) captive(ctx context.Context) {
	const url = "http://captive.apple.com/hotspot-detect.html"
	cl := &http.Client{
		Timeout:   r.o.Timeout,
		Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	x := Result{Section: "reach", Kind: "captive", Name: "captive portal", Target: url}
	x.Cmd = hintFor(runtime.GOOS, x, "")
	req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
	t0 := time.Now()
	resp, err := cl.Do(req)
	if err != nil {
		x.Status, x.Detail = Fail, "probe failed: "+shortErr(ctx, err)
		r.emit(x)
		return
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
	x.MS = ms(time.Since(t0))
	if resp.StatusCode == 200 && strings.Contains(string(body), "Success") {
		x.Status, x.Detail = OK, "none (apple probe answered Success)"
	} else {
		x.Status = Warn
		x.Detail = fmt.Sprintf("intercepted: HTTP %d", resp.StatusCode)
		if loc := resp.Header.Get("Location"); loc != "" {
			x.Detail += " → " + loc
		}
	}
	r.emit(x)
}

// ---------------------------------------------------------------- dns

func (r *Runner) dnsBase(ctx context.Context) {
	for _, n := range r.o.Names {
		n := n
		r.spawnIn("dns", func() { r.lookup(ctx, "system", "system", "", "", n, false) })
	}
	r.spawnIn("dns", func() { r.lookup(ctx, "system", "system", "", "", canaryName, true) })
	for _, t := range r.o.profile().DNS {
		t := t
		r.spawnIn("dns", func() { r.lookup(ctx, "public", t.label, t.ip, "udp", r.o.Names[0], false) })
		if r.o.TCP && t.fam == "4" {
			r.spawnIn("dns", func() { r.lookup(ctx, "public", t.label, t.ip, "tcp", r.o.Names[0], false) })
		}
	}
	for _, s := range r.o.Servers {
		s := s
		r.spawnIn("dns", func() { r.lookup(ctx, "custom", "custom", s, "udp", r.o.Names[0], false) })
	}
}

// dependent probes need NetInfo: gateway ping, DHCP-offered / tailnet / stub DNS.
func (r *Runner) dependent(ctx context.Context, ni *NetInfo) {
	if r.o.Run["reach"] {
		if ni.GW4 != "" {
			r.spawnIn("reach", func() { r.ping(ctx, "gateway", target{"gateway", ni.GW4, "4"}) })
		}
		if ni.GW6 != "" && !r.o.No6 {
			gw := ni.GW6
			if strings.HasPrefix(gw, "fe80") && !strings.Contains(gw, "%") && ni.GW6If != "" {
				gw += "%" + ni.GW6If
			}
			r.spawnIn("reach", func() { r.ping(ctx, "gateway", target{"gateway", gw, "6"}) })
		}
	}
	if !r.o.Run["dns"] {
		return
	}
	seen := map[string]bool{}
	for _, t := range r.o.profile().DNS { // already queried as public
		seen[t.ip] = true
	}
	for _, s := range r.o.Servers {
		seen[s] = true
	}
	add := func(class, ip string) {
		if ip == "" || seen[ip] {
			return
		}
		seen[ip] = true
		r.spawnIn("dns", func() { r.lookup(ctx, class, class, ip, "udp", r.o.Names[0], false) })
		if class == "lan" {
			r.spawnIn("dns", func() { r.lookup(ctx, class, class, ip, "udp", canaryName, true) })
		}
	}
	if ni.DHCP != nil {
		for _, s := range ni.DHCP.DNS {
			add("lan", s)
		}
	}
	if ni.Tailnet {
		add("tailnet", "100.100.100.100")
	}
	for _, s := range ni.ResolvConf {
		add(resolverClass(s), s)
	}
}

// resolverClass classifies an OS-configured resolver. Tailscale's MagicDNS
// shows up as 100.100.100.100 and as fd7a:115c:a1e0::53; both are tailnet
// (kept as separate rows: different transports).
func resolverClass(s string) string {
	a, err := netip.ParseAddr(s)
	switch {
	case err != nil:
		return "os"
	case a.IsLoopback():
		return "stub"
	case ts4.Contains(a.Unmap()) || ts6.Contains(a):
		return "tailnet"
	}
	return "os"
}

const canaryName = "netcheck-canary.invalid"

func goResolver(server, network string, to time.Duration) *net.Resolver {
	return &net.Resolver{
		PreferGo:     true,
		StrictErrors: true,
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: to}).DialContext(ctx, network, net.JoinHostPort(server, "53"))
		},
	}
}

// lookup: server=="" means the OS path (getaddrinfo / libSystem on macOS).
func (r *Runner) lookup(ctx context.Context, class, label, server, network, name string, canary bool) {
	res, q, tgt := net.DefaultResolver, name, "os resolver"
	if server != "" {
		res, q, tgt = goResolver(server, network, r.o.Timeout), strings.TrimSuffix(name, ".")+".", server
		if network == "tcp" {
			tgt += "/tcp"
		}
	}
	x := Result{Section: "dns", Kind: "lookup", Class: class, Target: tgt, Name: label}
	if server != "" {
		x.Name = label + " " + tgt
	}
	if canary {
		x.Kind = "canary"
	}
	x.Cmd = hintFor(runtime.GOOS, x, name)
	cctx, cancel := context.WithTimeout(ctx, r.o.Timeout)
	defer cancel()
	t0 := time.Now()
	ips, err := res.LookupNetIP(cctx, "ip", q)
	x.MS = ms(time.Since(t0))

	var de *net.DNSError
	isDE := errors.As(err, &de)
	switch {
	case canary && err == nil:
		x.Status, x.Detail = Warn, fmt.Sprintf("%s answered %s — NXDOMAIN hijack", name, ips[0])
	case canary && isDE && de.IsNotFound:
		x.Status, x.Detail = OK, name+" → NXDOMAIN (honest)"
	case err == nil:
		x.Status, x.Detail = OK, name+" → "+ipSummary(ips)
		if x.MS > slowDNS {
			x.Status, x.Detail = Warn, x.Detail+"  (slow)"
		}
	case cctx.Err() != nil || (isDE && de.IsTimeout):
		x.Status, x.Detail = Fail, name+"  timeout"
	case isDE && de.IsNotFound:
		x.Status, x.Detail = Fail, name+"  NXDOMAIN"
	case strings.Contains(err.Error(), "address family not supported"):
		x.Status, x.Detail = Skip, name+"  no IPv6 stack on this host"
	case isDE:
		x.Status, x.Detail = Fail, name+"  "+de.Err
	default:
		x.Status, x.Detail = Fail, name+"  "+shortErr(cctx, err)
	}
	if x.Status == Fail || x.Status == Skip || canary {
		x.MS = 0
	}
	r.emit(x)
}

func ipSummary(ips []netip.Addr) string {
	if len(ips) == 0 {
		return "(empty)"
	}
	sort.Slice(ips, func(i, j int) bool { return ips[i].Is4() && !ips[j].Is4() })
	s := ips[0].String()
	if len(ips) > 1 {
		s += fmt.Sprintf(" +%d", len(ips)-1)
	}
	return s
}

// ---------------------------------------------------------------- local net info

type Iface struct {
	Name    string
	Addrs   []string
	Tailnet bool
	MAC     net.HardwareAddr // own hardware address; empty on utun etc.
}

type DHCP struct {
	Iface, Domain, Server, Router, Lease string
	DNS                                  []string
	Extra                                []string
}

type NetInfo struct {
	Ifaces                        []Iface
	GW4, GW4If, GW6, GW6If, GWMAC string
	DHCP                          *DHCP
	ResolvConf, Search, DNSLines  []string
	Tailnet, WSL                  bool
}

var (
	ts4 = netip.MustParsePrefix("100.64.0.0/10")
	ts6 = netip.MustParsePrefix("fd7a:115c:a1e0::/48")
)

func gatherNet(ctx context.Context, verbose bool) *NetInfo {
	ni := &NetInfo{}
	ifs, _ := net.Interfaces()
	for _, it := range ifs {
		if it.Flags&net.FlagUp == 0 || it.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := it.Addrs()
		ifc := Iface{Name: it.Name, MAC: it.HardwareAddr}
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			if ipn.IP.IsLinkLocalUnicast() && !verbose {
				continue
			}
			if ip, ok := netip.AddrFromSlice(ipn.IP); ok && (ts4.Contains(ip.Unmap()) || ts6.Contains(ip)) {
				ifc.Tailnet = true
			}
			ifc.Addrs = append(ifc.Addrs, ipn.String())
		}
		if len(ifc.Addrs) > 0 {
			ni.Ifaces = append(ni.Ifaces, ifc)
			ni.Tailnet = ni.Tailnet || ifc.Tailnet
		}
	}
	ni.ResolvConf, ni.Search = readResolvConf("/etc/resolv.conf")
	platformNet(ctx, ni, verbose)
	return ni
}

// showIface: -i globs (path.Match) win; else -v shows every interface; else
// only those carrying a default route, the tailnet one(s), and en0 (gatherNet
// lists only interfaces that are up).
func showIface(i Iface, ni *NetInfo, verbose bool, globs []string) bool {
	if len(globs) > 0 {
		for _, g := range globs {
			if ok, _ := path.Match(strings.TrimSpace(g), i.Name); ok {
				return true
			}
		}
		return false
	}
	return verbose || i.Tailnet || i.Name == "en0" ||
		(i.Name != "" && (i.Name == ni.GW4If || i.Name == ni.GW6If))
}

// locallyAdministered: bit 0x02 of the first octet, set by private/randomised
// Wi-Fi addresses (and VMs); clear on vendor-assigned (OUI) addresses.
func locallyAdministered(hw net.HardwareAddr) bool {
	return len(hw) > 0 && hw[0]&0x02 != 0
}

func macNote(hw net.HardwareAddr) string {
	if len(hw) == 0 {
		return ""
	}
	if locallyAdministered(hw) {
		return "mac " + hw.String() + " private"
	}
	return "mac " + hw.String()
}

func (r *Runner) emitNet(ni *NetInfo) {
	row := func(kind, name string, st Status, det string) {
		x := Result{Section: "net", Kind: kind, Name: name, Status: st, Detail: det}
		arg := ""
		switch kind {
		case "iface":
			arg = name
		case "route":
			x.Fam = "4"
			if strings.HasSuffix(name, "v6") {
				x.Fam = "6"
			}
		case "dhcp":
			if ni.DHCP != nil {
				arg = ni.DHCP.Iface
			}
		}
		x.Cmd = hintFor(runtime.GOOS, x, arg)
		r.emit(x)
	}
	for _, i := range ni.Ifaces {
		if !showIface(i, ni, r.o.Verbose, r.o.Iface) {
			continue
		}
		d := strings.Join(i.Addrs, "  ")
		if m := macNote(i.MAC); m != "" {
			d += "  " + m
		}
		if i.Tailnet {
			d += "  [tailnet]"
		}
		row("iface", i.Name, Info, d)
	}
	if ni.GW4 != "" || ni.GW4If != "" {
		d := "via " + orDash(ni.GW4) + " dev " + orDash(ni.GW4If)
		if ni.GWMAC != "" {
			d += "  mac " + ni.GWMAC
		}
		row("route", "default v4", Info, d)
	} else {
		row("route", "default v4", Warn, "no default route")
	}
	if ni.GW6 != "" || ni.GW6If != "" {
		row("route", "default v6", Info, "via "+orDash(ni.GW6)+" dev "+orDash(ni.GW6If))
	}
	if d := ni.DHCP; d != nil {
		parts := []string{"dns " + orDash(strings.Join(d.DNS, ", "))}
		for _, kv := range [][2]string{{"domain", d.Domain}, {"server", d.Server}, {"router", d.Router}, {"lease", d.Lease}} {
			if kv[1] != "" {
				parts = append(parts, kv[0]+" "+kv[1])
			}
		}
		row("dhcp", "dhcp "+d.Iface, Info, strings.Join(parts, " · "))
		for _, e := range d.Extra {
			row("dhcp", "  option", Info, e)
		}
	} else if ni.WSL {
		row("dhcp", "dhcp", Info, "WSL: no DHCP inside the VM; DNS comes from the Windows host")
	} else {
		row("dhcp", "dhcp", Info, "no lease info found")
	}
	if len(ni.ResolvConf) > 0 || len(ni.Search) > 0 {
		d := "ns " + orDash(strings.Join(ni.ResolvConf, " "))
		if len(ni.Search) > 0 {
			d += " · search " + strings.Join(ni.Search, " ")
		}
		row("dnscfg", "resolv.conf", Info, d)
	}
	for _, l := range ni.DNSLines {
		row("dnscfg", "resolver", Info, l)
	}
}

// ---------------------------------------------------------------- helpers

func readResolvConf(path string) (ns, search []string) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fs := strings.Fields(sc.Text())
		if len(fs) < 2 || strings.HasPrefix(fs[0], "#") {
			continue
		}
		switch fs[0] {
		case "nameserver":
			ns = append(ns, fs[1])
		case "search", "domain":
			search = append(search, fs[1:]...)
		}
	}
	return
}

// sh runs a helper command, best effort, capped at 1.5s; "" if missing or failing.
// Every run is captured into the context's rawLog (history keeps whole outputs).
func sh(ctx context.Context, name string, args ...string) string {
	if _, err := exec.LookPath(name); err != nil {
		return ""
	}
	cctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	t0 := time.Now()
	out, err := exec.CommandContext(cctx, name, args...).Output()
	if rl := rawFrom(ctx); rl != nil {
		rc := RawCmd{Cmd: strings.Join(append([]string{name}, args...), " "), Out: string(out), MS: ms(time.Since(t0))}
		if err != nil {
			rc.Err = shortErr(cctx, err)
		}
		rl.add(rc)
	}
	return string(out)
}

// ---------------------------------------------------------------- raw capture

// RawCmd is one external command's whole output, kept for history and -vvv.
type RawCmd struct {
	Cmd string  `json:"cmd"`
	Out string  `json:"out"`
	Err string  `json:"err,omitempty"`
	MS  float64 `json:"ms"`
}

type rawLog struct {
	mu   sync.Mutex
	cmds []RawCmd
}

func (l *rawLog) add(c RawCmd) { l.mu.Lock(); l.cmds = append(l.cmds, c); l.mu.Unlock() }

// All returns captured commands sorted by command line (stable for diffs).
func (l *rawLog) All() []RawCmd {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := append([]RawCmd(nil), l.cmds...)
	sort.Slice(out, func(i, j int) bool { return out[i].Cmd < out[j].Cmd })
	return out
}

type rawKey struct{}

func withRaw(ctx context.Context, l *rawLog) context.Context {
	return context.WithValue(ctx, rawKey{}, l)
}
func rawFrom(ctx context.Context) *rawLog {
	l, _ := ctx.Value(rawKey{}).(*rawLog)
	return l
}

func lastLine(s, def string) string {
	ls := strings.Split(strings.TrimSpace(s), "\n")
	for i := len(ls) - 1; i >= 0; i-- {
		if l := strings.TrimSpace(ls[i]); l != "" {
			return trunc(l, 60)
		}
	}
	return def
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func v6s(fam string) string {
	if fam == "6" {
		return "6"
	}
	return ""
}

// ---------------------------------------------------------------- history

func runHistory(args []string) int {
	fs := flag.NewFlagSet("history", flag.ContinueOnError)
	n := fs.Int("n", 15, "recent runs to show")
	byNet := fs.Bool("by-net", false, "aggregate per network (gateway MAC)")
	if err := fs.Parse(args); err != nil {
		return 3
	}
	f, err := os.Open(logFile())
	if err != nil {
		fmt.Fprintf(os.Stderr, "netcheck: no history yet (%s) — run with -log or NETCHECK_LOG=1\n", logFile())
		return 1
	}
	defer f.Close()
	var recs []runRec
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<24)
	for sc.Scan() {
		var rr runRec
		if json.Unmarshal(sc.Bytes(), &rr) == nil {
			recs = append(recs, rr)
		}
	}
	if *byNet {
		type agg struct {
			runs, bad int
			last      time.Time
			dns       map[string][]float64
			dom       string
		}
		m := map[string]*agg{}
		for _, rr := range recs {
			a := m[rr.NetID]
			if a == nil {
				a = &agg{dns: map[string][]float64{}}
				m[rr.NetID] = a
			}
			a.runs++
			if rr.Exit >= 2 {
				a.bad++
			}
			a.last, a.dom = rr.TS, rr.Domain
			for c, v := range dnsMS(rr.Results) {
				a.dns[c] = append(a.dns[c], v)
			}
		}
		fmt.Printf("%-20s %-10s %5s %6s  %-16s %s\n", "net", "domain", "runs", "broken", "last", "median dns ms")
		for id, a := range m {
			fmt.Printf("%-20s %-10s %5d %5.0f%%  %-16s %s\n", trunc(id, 20), trunc(orDash(a.dom), 10), a.runs,
				100*float64(a.bad)/float64(a.runs), a.last.Format("2006-01-02 15:04"), medians(a.dns))
		}
		return 0
	}
	if len(recs) > *n {
		recs = recs[len(recs)-*n:]
	}
	for _, rr := range recs {
		note := ""
		if len(rr.Notes) > 0 {
			note = rr.Notes[0]
		}
		dm := map[string][]float64{}
		for c, v := range dnsMS(rr.Results) {
			dm[c] = []float64{v}
		}
		fmt.Printf("%s  %-18s exit %d  %-40s %s\n", rr.TS.Format("01-02 15:04"), trunc(rr.NetID, 18),
			rr.Exit, trunc(note, 40), medians(dm))
	}
	return 0
}

// dnsMS: fastest successful lookup per class in one run.
func dnsMS(rs []Result) map[string]float64 {
	out := map[string]float64{}
	for _, x := range rs {
		if x.Section == "dns" && x.Kind == "lookup" && x.Status != Fail && x.MS > 0 {
			if v, ok := out[x.Class]; !ok || x.MS < v {
				out[x.Class] = x.MS
			}
		}
	}
	return out
}

func medians(m map[string][]float64) string {
	var parts []string
	for _, c := range []string{"system", "lan", "stub", "tailnet", "public"} {
		vs := m[c]
		if len(vs) == 0 {
			continue
		}
		sort.Float64s(vs)
		parts = append(parts, fmt.Sprintf("%s %.0f", c, vs[len(vs)/2]))
	}
	return strings.Join(parts, "  ")
}
