package app

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"math"
	"net"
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

	"github.com/mcint/netcheck/internal/dnswire"
)

// target: a public destination; the sets live in profile.go.
type target struct{ label, ip, fam string }

const slowDNS = 300.0 // ms

// ---------------------------------------------------------------- reach

// probeSpec is one probe to spawn: the attributes a filter sees, plus what
// the runner needs to run it. The *Plan functions are pure: they decide what
// is spawned (profile, pulled providers, IP overrides, then Opts.want).
type probeSpec struct {
	probeAttrs
	phase  string
	t      target    // reach: the tcp/icmp destination (ip may carry a %zone)
	ep     captiveEP // reach: captive
	label  string    // dns: row label
	server string    // dns: "" = the OS path
	qname  string    // dns
	qtype  string    // dns: a record type from dns(…); "" = the combined A+AAAA lookup
}

func famOf(ip string) string {
	a, err := netip.ParseAddr(ip)
	switch {
	case err != nil:
		return ""
	case a.Unmap().Is4():
		return "4"
	}
	return "6"
}

// providerOf: a target's label, unless the label is only the IP itself.
func providerOf(t target) string {
	if t.label == t.ip {
		return ""
	}
	return t.label
}

// candidates: base, then the known public targets of the pulled providers
// for each family the base has none of that provider's (so :quad9 under
// quick keeps quick's single Quad9 address), then the IP overrides (labelled by provider when well known); deduped by IP.
// An explicit address runs even under -4.
func candidates(base []target, pulled dimSet, overrides []string, no4, no6 bool) []target {
	seen := map[string]bool{}
	var out []target
	add := func(t target) {
		if !seen[t.ip] {
			seen[t.ip] = true
			out = append(out, t)
		}
	}
	has := map[string]bool{} // provider+family already in the base
	for _, t := range base {
		add(t)
		has[t.label+t.fam] = true
	}
	for _, t := range allPublic { // the profile's own choice wins: pull only what it lacks
		if pulled[t.label] && !has[t.label+t.fam] && !(t.fam == "6" && no6) && !(t.fam == "4" && no4) {
			add(t)
		}
	}
	for _, ip := range overrides {
		label := knownLabel[ip]
		if label == "" {
			label = ip
		}
		add(target{label, ip, famOf(ip)})
	}
	return out
}

func reachPlan(o *Opts) []probeSpec {
	var all []probeSpec
	for _, t := range candidates(o.profile().Reach, o.pulled("reach"), o.overrides("reach"), o.No4, o.No6) { // -4/-6 already applied
		for _, k := range []string{"tcp", "icmp"} {
			all = append(all, probeSpec{probeAttrs: probeAttrs{provider: providerOf(t), fam: t.fam, class: "internet", kind: k, target: t.ip},
				phase: "reach", t: t})
		}
	}
	caps := append([]string(nil), o.profile().Captive...)
	pulled := o.pulled("reach")
	for _, n := range strings.Split(captiveNames(), ", ") {
		if pulled[n] && !contains(caps, n) {
			caps = append(caps, n)
		}
	}
	for _, n := range caps {
		all = append(all, probeSpec{probeAttrs: probeAttrs{provider: n, kind: "captive"}, phase: "reach", ep: captiveEndpoints[n]})
	}
	return wanted(o, all)
}

func wanted(o *Opts, all []probeSpec) []probeSpec {
	var out []probeSpec
	for _, s := range all {
		if o.want(s.phase, s.probeAttrs) {
			out = append(out, s)
		}
	}
	return out
}

func contains(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}

func (r *Runner) reach(ctx context.Context) {
	for _, s := range reachPlan(r.o) {
		s := s
		switch s.kind {
		case "tcp":
			r.spawnIn("reach", func() { r.tcp(ctx, s.class, s.t) })
		case "icmp":
			r.spawnIn("reach", func() { r.ping(ctx, s.class, s.t) })
		case "captive":
			r.spawnIn("reach", func() { r.captiveProbe(ctx, s.ep) })
		}
	}
}

func (r *Runner) tcp(ctx context.Context, class string, t target) {
	addr := net.JoinHostPort(t.ip, "443")
	cctx, cancel := context.WithTimeout(ctx, r.o.Timeout)
	defer cancel()
	t0 := time.Now()
	c, err := (&net.Dialer{}).DialContext(cctx, "tcp", addr)
	x := Result{Section: "reach", Kind: "tcp", Class: class, Fam: t.fam,
		Name: "tcp" + t.fam + " " + t.label, Target: addr, MS: ms(time.Since(t0)), Provider: providerOf(t)}
	x.Cmd = hintFor(runtime.GOOS, x, "")
	if err != nil {
		x.Status, x.Detail, x.MS = Fail, addr+"  "+shortErr(cctx, err), 0
		if noRoute(err) {
			x.Status, x.Detail = Skip, "no IPv"+t.fam+" route"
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
		Name: "icmp" + t.fam + " " + t.label, Target: t.ip}
	if class != "gateway" {
		x.Provider = providerOf(t)
	}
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
	case noRoute(errors.New(string(out))):
		x.Status, x.Detail = Skip, "no IPv"+t.fam+" route"
	default:
		x.Status, x.Detail = Fail, t.ip+"  "+lastLine(string(out), "no reply")
	}
	r.emit(x)
}

// ---------------------------------------------------------------- dns

// dnsPublic: the resolvers queried as public: the profile's, plus the pulled
// providers' known resolvers.
func dnsPublic(o *Opts) []target {
	return candidates(o.profile().DNS, o.pulled("dns"), nil, o.No4, o.No6)
}

func dnsSpec(class, label, server, transport, qname string, canary bool) probeSpec {
	kind := "lookup"
	if canary {
		kind = "canary"
	}
	prov := knownLabel[server]
	if class == "public" {
		prov = label
	}
	return probeSpec{probeAttrs: probeAttrs{provider: prov, fam: famOf(server), class: class, kind: kind, transport: transport, target: server},
		phase: "dns", label: label, server: server, qname: qname}
}

// dnsTransports: what direct queries travel over, in canonical order: udp
// always, tcp under -tcp, the profile's (all: dot, doh), and any transport a
// dns filter names (so dns:doh spawns DoH; Opts.want then keeps only it).
func dnsTransports(o *Opts) []string {
	on := map[string]bool{"udp": true, "tcp": o.TCP}
	for _, t := range o.profile().Transports {
		on[t] = true
	}
	if o.Sel != nil {
		for _, f := range o.Sel.Filters["dns"] {
			for t := range f.Transport {
				on[t] = true
			}
		}
	}
	var out []string
	for _, t := range []string{"udp", "tcp", "dot", "doh"} {
		if on[t] {
			out = append(out, t)
		}
	}
	return out
}

// directSpecs: one lookup of qname at server per transport. DoT and DoH run
// only where encEndpoints knows the server's endpoint (public providers).
func directSpecs(o *Opts, class, label, server, qname string) []probeSpec {
	var out []probeSpec
	for _, tr := range dnsTransports(o) {
		if _, ok := encEndpoints[server]; (tr == "dot" || tr == "doh") && !ok {
			continue
		}
		out = append(out, dnsSpec(class, label, server, tr, qname, false))
	}
	return out
}

// typed expands each lookup into one spec per record type when dns(…) named
// types; canaries stay a single address query.
func typed(o *Opts, specs []probeSpec) []probeSpec {
	if len(o.Types) == 0 {
		return specs
	}
	var out []probeSpec
	for _, s := range specs {
		if s.phase != "dns" || s.kind != "lookup" {
			out = append(out, s)
			continue
		}
		for _, t := range o.Types {
			s.qtype = t
			out = append(out, s)
		}
	}
	return out
}

func dnsBasePlan(o *Opts) []probeSpec {
	var all []probeSpec
	for _, n := range o.Names {
		all = append(all, dnsSpec("system", "system", "", "", n, false))
	}
	all = append(all, dnsSpec("system", "system", "", "", canaryName, true))
	for _, t := range dnsPublic(o) {
		for _, s := range directSpecs(o, "public", t.label, t.ip, o.Names[0]) {
			s.provider = providerOf(t)
			all = append(all, s)
		}
	}
	for _, s := range o.Servers {
		all = append(all, directSpecs(o, "custom", "custom", s, o.Names[0])...)
	}
	return typed(o, wanted(o, all))
}

func (r *Runner) dnsBase(ctx context.Context) {
	for _, s := range dnsBasePlan(r.o) {
		s := s
		r.spawnIn("dns", func() { r.lookup(ctx, s) })
	}
}

// dependentPlan: probes that need NetInfo: gateway pings; DHCP-offered,
// tailnet, stub and OS resolvers; and dns IP overrides, which keep the class
// of a resolver they match (else public when well known, else custom).
func dependentPlan(o *Opts, ni *NetInfo) []probeSpec {
	var all []probeSpec
	if o.Run["reach"] {
		if ni.GW4 != "" && !o.No4 {
			all = append(all, probeSpec{probeAttrs: probeAttrs{fam: "4", class: "gateway", kind: "icmp", target: ni.GW4},
				phase: "reach", t: target{"gateway", ni.GW4, "4"}})
		}
		if ni.GW6 != "" && !o.No6 {
			gw := ni.GW6
			if strings.HasPrefix(gw, "fe80") && !strings.Contains(gw, "%") && ni.GW6If != "" {
				gw += "%" + ni.GW6If
			}
			ip, _, _ := strings.Cut(gw, "%")
			all = append(all, probeSpec{probeAttrs: probeAttrs{fam: "6", class: "gateway", kind: "icmp", target: ip},
				phase: "reach", t: target{"gateway", gw, "6"}})
		}
	}
	if o.Run["dns"] {
		seen := map[string]bool{}
		for _, t := range dnsPublic(o) { // already queried as public
			seen[t.ip] = true
		}
		for _, s := range o.Servers {
			seen[s] = true
		}
		add := func(class, label, ip string) {
			if ip == "" || seen[ip] {
				return
			}
			seen[ip] = true
			all = append(all, directSpecs(o, class, label, ip, o.Names[0])...)
			if class == "lan" {
				all = append(all, dnsSpec(class, label, ip, "udp", canaryName, true))
			}
		}
		if ni.DHCP != nil {
			for _, s := range ni.DHCP.DNS {
				add("lan", "lan", s)
			}
		}
		if ni.Tailnet {
			add("tailnet", "tailnet", "100.100.100.100")
		}
		for _, s := range ni.ResolvConf {
			add(resolverClass(s), resolverClass(s), s)
		}
		for _, ip := range o.overrides("dns") {
			switch c := resolverClass(ip); {
			case c != "os":
				add(c, c, ip)
			case knownLabel[ip] != "":
				add("public", knownLabel[ip], ip)
			default:
				add("custom", "custom", ip)
			}
		}
	}
	return typed(o, wanted(o, all))
}

// dependent spawns the probes that need NetInfo.
func (r *Runner) dependent(ctx context.Context, ni *NetInfo) {
	for _, s := range dependentPlan(r.o, ni) {
		s := s
		switch s.phase {
		case "reach":
			r.spawnIn("reach", func() { r.ping(ctx, "gateway", s.t) })
		case "dns":
			r.spawnIn("dns", func() { r.lookup(ctx, s) })
		}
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
	if network == "" {
		network = "udp"
	}
	return &net.Resolver{
		PreferGo:     true,
		StrictErrors: true,
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: to}).DialContext(ctx, network, net.JoinHostPort(server, "53"))
		},
	}
}

// lookupName: label, then the transport when it isn't plain udp, then the
// server, then the record type: "quad9 doh 9.9.9.9 HTTPS". The transport comes
// before the address so a clipped name column never hides it.
func lookupName(label, server, transport, qtype string) string {
	parts := []string{label}
	if server != "" {
		if transport != "" && transport != "udp" {
			parts = append(parts, transport)
		}
		parts = append(parts, server)
	}
	if qtype != "" {
		parts = append(parts, qtype)
	}
	return strings.Join(parts, " ")
}

// lookup: server=="" means the OS path (getaddrinfo / libSystem on macOS).
func (r *Runner) lookup(ctx context.Context, s probeSpec) {
	class, label, server, transport, name, canary := s.class, s.label, s.server, s.transport, s.qname, s.kind == "canary"
	res, q, tgt := net.DefaultResolver, name, "os resolver"
	if server != "" {
		res, q, tgt = goResolver(server, transport, r.o.Timeout), strings.TrimSuffix(name, ".")+".", server
		switch transport {
		case "tcp":
			tgt += "/tcp"
		case "dot":
			tgt = net.JoinHostPort(server, "853")
		case "doh":
			tgt = net.JoinHostPort(server, "443")
		}
	}
	x := Result{Section: "dns", Kind: "lookup", Class: class, Target: tgt, Provider: s.provider, QType: s.qtype,
		Name: lookupName(label, server, transport, s.qtype)}
	if server != "" {
		x.Transport = transport
		if x.Transport == "" {
			x.Transport = "udp"
		}
	}
	if canary {
		x.Kind = "canary"
	}
	x.Cmd = hintFor(runtime.GOOS, x, name)
	cctx, cancel := context.WithTimeout(ctx, r.o.Timeout)
	defer cancel()
	if s.qtype != "" {
		r.emit(r.lookupTyped(cctx, x, server, transport, name, s.qtype))
		return
	}
	t0 := time.Now()
	if transport == "dot" || transport == "doh" {
		rs, err := encQuery(cctx, transport, server, name, []uint16{dnswire.TypeA, dnswire.TypeAAAA})
		x.MS = ms(time.Since(t0))
		if err != nil && cctx.Err() != nil {
			err = cctx.Err()
		}
		x.Status, x.Detail = encOutcome(name, rs, err)
		if x.Status == OK && x.MS > slowDNS {
			x.Status, x.Detail = Warn, x.Detail+"  (slow)"
		}
		if x.Status == Fail || x.Status == Skip {
			x.MS = 0
		}
		r.emit(x)
		return
	}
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
	case noRoute(err):
		x.Status, x.Detail = Skip, name+"  no IPv6 route"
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

// lookupTyped fills row x for one record type. A direct server is asked over
// the wire (dnswire.go); the system path (getaddrinfo) answers A and AAAA
// only, so other types are a Skip there.
func (r *Runner) lookupTyped(ctx context.Context, x Result, server, network, name, qtype string) Result {
	t0 := time.Now()
	if server == "" {
		fam := map[string]string{"A": "ip4", "AAAA": "ip6"}[qtype]
		if fam == "" {
			x.Status, x.Detail = Skip, "system path resolves A/AAAA only"
			return x
		}
		ips, err := net.DefaultResolver.LookupNetIP(ctx, fam, name)
		x.MS = ms(time.Since(t0))
		var de *net.DNSError
		switch {
		case err == nil:
			x.Status, x.Detail = OK, name+" → "+ipSummary(ips)
		case ctx.Err() != nil || (errors.As(err, &de) && de.IsTimeout):
			x.Status, x.Detail = Fail, name+"  timeout"
		case errors.As(err, &de) && de.IsNotFound:
			// getaddrinfo can't tell NXDOMAIN from "no record of this family":
			// if the name has any address, it is the latter.
			if _, e := net.DefaultResolver.LookupNetIP(ctx, "ip", name); e == nil {
				x.Status, x.Detail = OK, name+" → no "+qtype+" record"
			} else {
				x.Status, x.Detail = Fail, name+"  NXDOMAIN"
			}
		default:
			x.Status, x.Detail = Fail, name+"  "+shortErr(ctx, err)
		}
	} else if network == "dot" || network == "doh" {
		code, _, _ := dnswire.LookupType(qtype)
		var m *dnswire.Msg
		rs, err := encQuery(ctx, network, server, name, []uint16{code})
		x.MS = ms(time.Since(t0))
		if err != nil && ctx.Err() != nil {
			err = ctx.Err()
		}
		if len(rs) > 0 {
			m = rs[0]
		}
		x.Status, x.Detail = typedOutcome(name, qtype, m, err)
	} else {
		code, _, _ := dnswire.LookupType(qtype)
		m, err := dnswire.Query(ctx, network, server, name, code)
		x.MS = ms(time.Since(t0))
		if err != nil && ctx.Err() != nil {
			err = ctx.Err()
		}
		x.Status, x.Detail = typedOutcome(name, qtype, m, err)
	}
	if x.Status == OK && x.MS > slowDNS {
		x.Status, x.Detail = Warn, x.Detail+"  (slow)"
	}
	if x.Status == Fail || x.Status == Skip {
		x.MS = 0
	}
	return x
}

// typedOutcome judges a direct typed query: an answer summarises; NOERROR
// without a record of the type is OK; NXDOMAIN and other rcodes fail.
func typedOutcome(name, qtype string, m *dnswire.Msg, err error) (Status, string) {
	var te *tlsError
	switch {
	case noRoute(err):
		return Skip, name + "  no IPv6 route"
	case errors.As(err, &te):
		return Fail, name + "  " + te.Error()
	case err != nil && m != nil && m.TC:
		return Fail, name + "  truncated, TCP " + shortErr(context.Background(), err)
	case err != nil:
		return Fail, name + "  " + shortErr(context.Background(), err)
	case m.RCode != 0:
		return Fail, name + "  " + dnswire.RCodeName(m.RCode)
	}
	code, _, _ := dnswire.LookupType(qtype)
	if s := m.Summary(code); s != "" {
		return OK, name + " → " + s
	}
	return OK, name + " → no " + qtype + " record"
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
	Metered                       bool // macOS marks the physical interface expensive: a hotspot, usually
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
	// both families always get a row; a family without a route is a Skip, and
	// no route in any family is a Fail
	has4, has6 := ni.GW4 != "" || ni.GW4If != "", ni.GW6 != "" || ni.GW6If != ""
	for _, f := range []struct {
		fam, gw, ifc string
		has          bool
	}{{"4", ni.GW4, ni.GW4If, has4}, {"6", ni.GW6, ni.GW6If, has6}} {
		if !r.o.famOK(f.fam) {
			continue
		}
		name := "default v" + f.fam
		switch {
		case f.has:
			d := "via " + orDash(f.gw) + " dev " + orDash(f.ifc)
			if f.fam == "4" && ni.GWMAC != "" {
				d += "  mac " + ni.GWMAC
			}
			row("route", name, Info, d)
		case !has4 && !has6:
			row("route", name, Fail, "no default route (no family has one)")
		default:
			row("route", name, Skip, "no IPv"+f.fam+" default route")
		}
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
