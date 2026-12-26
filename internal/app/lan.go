package app

// lan: what else is on this network (docs/specs/cli.md § lan). The default
// sends nothing: it merges the kernel's neighbour tables with the copies every
// logged run kept. --names, --sweep and `lan dns` send, within stated limits.

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mcint/netcheck/internal/oui"
	"github.com/mcint/netcheck/internal/store"
	"github.com/mcint/netcheck/internal/termsafe"
)

const (
	lanBudget   = 10 * time.Second // the whole command, however much is left to ask
	lanMaxSweep = 1024             // addresses: a /22
)

// Everything that touches the network or the system, so tests can replace it.
var (
	lanScan = func(ctx context.Context) (*NetInfo, []neigh) {
		tbl := make(chan []neigh, 1)
		go func() { tbl <- neighTable(ctx) }()
		return gatherNet(ctx, false), <-tbl
	}
	// lanPoke sends one byte to the discard port. The kernel must resolve the
	// address first, which is the point: the reply lands in the neighbour table.
	lanPoke = func(ip string) {
		if c, err := net.Dial("udp", net.JoinHostPort(ip, "9")); err == nil {
			_, _ = c.Write([]byte{0})
			c.Close()
		}
	}
	lanGap = 20 * time.Millisecond // between DNS queries; sweeps use a quarter
)

const lanUsage = `usage: netcheck lan [--since DUR | --all] [--json]   devices seen here in the last 24h; sends nothing
       netcheck lan --net REF                       another network, from history (place name or ID)
       netcheck lan --names                         ask the LAN DNS server for each device's name
       netcheck lan --sweep [--force]               nudge every address first (1 datagram each)
       netcheck lan dns [--json]                    each LAN DNS server: what it answers, which names it knows
`

// lanDev is one device: a MAC and everything known about it here.
type lanDev struct {
	MAC     string    `json:"mac"`
	IPs     []string  `json:"ips"` // newest sighting first, IPv4 before IPv6
	Vendor  string    `json:"vendor,omitempty"`
	Private bool      `json:"private,omitempty"`
	Name    string    `json:"name,omitempty"`
	Roles   []string  `json:"roles,omitempty"`
	Sources []string  `json:"sources"`
	First   time.Time `json:"first"`
	Last    time.Time `json:"last"`
	Now     bool      `json:"now"` // in the kernel's table at this moment
	Runs    int64     `json:"runs"`

	ipAt map[string]time.Time
}

// lanDevs merges sightings into devices.
type lanDevs map[string]*lanDev

func (ds lanDevs) see(n neigh, src string, first, last time.Time, runs int64) {
	d := ds[n.MAC]
	if d == nil {
		d = &lanDev{MAC: n.MAC, First: first, Last: last, Private: oui.MACLocal(n.MAC), ipAt: map[string]time.Time{}}
		ds[n.MAC] = d
	}
	if first.Before(d.First) {
		d.First = first
	}
	if last.After(d.Last) {
		d.Last = last
	}
	d.Runs += runs
	if at, ok := d.ipAt[n.IP]; !ok || last.After(at) {
		d.ipAt[n.IP] = last
	}
	if !slices.Contains(d.Sources, src) {
		d.Sources = append(d.Sources, src)
	}
}

// onLAN keeps the entries that are devices on lan. IPv6 entries count only on
// an interface that also has an IPv4 neighbour (or the gateway) in the range,
// since a link-local address doesn't say which network it's from.
func onLAN(table []neigh, lan netip.Prefix, ifc string) (keep []neigh, silent int) {
	ifaces := map[string]bool{}
	if ifc != "" {
		ifaces[ifc] = true
	}
	in := func(n neigh) bool {
		a, err := netip.ParseAddr(n.IP)
		return err == nil && lan.IsValid() && lan.Contains(a)
	}
	if ifc == "" {
		for _, n := range table {
			if n.Fam == "4" && in(n) {
				ifaces[n.Iface] = true
			}
		}
	}
	for _, n := range table {
		switch {
		case !ifaces[n.Iface] || n.Permanent || n.Fam == "4" && !in(n):
		case n.MAC == "":
			if n.Fam == "4" {
				silent++
			}
		case !oui.MACMulticast(n.MAC): // also drops broadcast
			keep = append(keep, n)
		}
	}
	return keep, silent
}

// lanHistory adds what logged runs on network key had in their tables. Equal
// tables share one stored copy, so this reads each distinct output once.
func lanHistory(s store.Store, key string, lan netip.Prefix, ds lanDevs) error {
	rows, err := s.Query(`SELECT g.cmd AS cmd, raw.out AS out, g.first AS first, g.last AS last, g.n AS n FROM
		(SELECT r.cmd AS cmd, r.sha AS sha, min(runs.ts) AS first, max(runs.ts) AS last, count(*) AS n
			FROM run_raw r JOIN runs ON runs.id = r.run_id
			WHERE runs.net = ? AND r.cmd IN ('arp -an', 'ndp -an', 'ip neigh') GROUP BY r.cmd, r.sha) g
		JOIN raw ON raw.sha = g.sha`, key)
	if err != nil {
		return err
	}
	for _, r := range rows {
		first, err1 := time.Parse(time.RFC3339Nano, r.Str("first"))
		last, err2 := time.Parse(time.RFC3339Nano, r.Str("last"))
		if err1 != nil || err2 != nil {
			continue
		}
		var table []neigh
		cmd := r.Str("cmd")
		switch cmd {
		case "arp -an":
			table = parseArpDarwin(r.RawUnsafeToPrint("out"))
		case "ndp -an":
			table = parseNdpDarwin(r.RawUnsafeToPrint("out"))
		case "ip neigh":
			table = parseIPNeigh(r.RawUnsafeToPrint("out"))
		}
		if cmd == "ndp -an" { // no IPv4 here to tell the interface by: only add to known devices
			for _, n := range table {
				if d := ds[n.MAC]; d != nil && !n.Permanent {
					ds.see(n, "log", first, last, 0)
				}
			}
			continue
		}
		keep, _ := onLAN(table, lan, "")
		counted := map[string]bool{}
		for _, n := range keep {
			runs := r.Int("n")
			if counted[n.MAC] {
				runs = 0
			}
			counted[n.MAC] = true
			ds.see(n, "log", first, last, runs)
		}
	}
	return nil
}

// list returns the devices in address order.
func (ds lanDevs) list() []*lanDev {
	out := make([]*lanDev, 0, len(ds))
	for _, d := range ds {
		d.IPs = d.IPs[:0]
		for ip := range d.ipAt {
			d.IPs = append(d.IPs, ip)
		}
		sort.Slice(d.IPs, func(i, j int) bool {
			a, b := d.IPs[i], d.IPs[j]
			if v6a, v6b := strings.Contains(a, ":"), strings.Contains(b, ":"); v6a != v6b {
				return v6b
			}
			if !d.ipAt[a].Equal(d.ipAt[b]) {
				return d.ipAt[a].After(d.ipAt[b])
			}
			return a < b
		})
		sort.Strings(d.Sources)
		out = append(out, d)
	}
	addr := func(d *lanDev) netip.Addr { a, _ := netip.ParseAddr(d.IPs[0]); return a }
	sort.Slice(out, func(i, j int) bool {
		if a, b := addr(out[i]), addr(out[j]); a != b {
			return a.Less(b)
		}
		return out[i].MAC < out[j].MAC
	})
	return out
}

// parseSince: a Go duration, or days as "7d".
func parseSince(s string) (time.Duration, error) {
	bad := fmt.Errorf("--since wants a duration like 90m, 24h or 7d, not %q", s)
	var d time.Duration
	if n, ok := strings.CutSuffix(s, "d"); ok {
		days, err := strconv.ParseFloat(n, 64)
		if err != nil || !(days > 0 && days < 36500) { // also rejects NaN
			return 0, bad
		}
		d = time.Duration(days * 24 * float64(time.Hour))
	} else if p, err := time.ParseDuration(s); err == nil {
		d = p
	}
	if d <= 0 {
		return 0, bad
	}
	return d, nil
}

// sweepTargets: every host address in lan but skip, if it's private and small.
func sweepTargets(lan string, skip []string) ([]string, error) {
	p, err := netip.ParsePrefix(lan)
	switch {
	case err != nil || !p.Addr().Is4():
		return nil, errors.New("no IPv4 range to sweep")
	case !p.Addr().IsPrivate():
		return nil, fmt.Errorf("%s is not a private range", p)
	case 1<<(32-p.Bits()) > lanMaxSweep:
		return nil, fmt.Errorf("%s is too big to sweep (at most %d addresses)", p, lanMaxSweep)
	}
	var out []string
	for a := p.Masked().Addr().Next(); p.Contains(a.Next()); a = a.Next() { // not the network or broadcast address
		if s := a.String(); !slices.Contains(skip, s) {
			out = append(out, s)
		}
	}
	return out, nil
}

// pause waits d, or less if ctx ends; it reports whether to go on.
func pause(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	select {
	case <-ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}

func runLAN(args []string) int { return lanCmd(os.Stdout, args) }

func lanCmd(w io.Writer, args []string) int {
	fs := flag.NewFlagSet("lan", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	since := fs.String("since", "24h", "")
	all := fs.Bool("all", false, "")
	asJSON := fs.Bool("json", false, "")
	names := fs.Bool("names", false, "")
	sweep := fs.Bool("sweep", false, "")
	force := fs.Bool("force", false, "")
	ref := fs.String("net", "", "")
	usageErr := func(msg string) int {
		fmt.Fprintf(w, "netcheck lan: %s\n%s", msg, lanUsage)
		return 3
	}
	var pos []string
	for rest := args; ; { // flags and words in any order
		if err := fs.Parse(rest); errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(w, lanUsage)
			return 0
		} else if err != nil {
			return usageErr(err.Error())
		}
		if rest = fs.Args(); len(rest) == 0 {
			break
		}
		pos, rest = append(pos, rest[0]), rest[1:]
	}
	dns := len(pos) == 1 && pos[0] == "dns"
	window, err := parseSince(*since)
	switch {
	case len(pos) > 0 && !dns:
		return usageErr(fmt.Sprintf("unknown subcommand %q", pos[0]))
	case err != nil:
		return usageErr(err.Error())
	case *ref != "" && (*names || *sweep || dns):
		return usageErr("--net reads history; it can't be combined with anything that sends")
	case dns && (*names || *sweep):
		return usageErr("lan dns already looks names up, and doesn't sweep")
	case *force && !*sweep:
		return usageErr("--force only goes with --sweep")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, lanBudget)
	defer cancel()

	// history is optional, except with --net
	var nets []knownNet
	s, serr := openExisting()
	if serr == nil {
		defer s.Close()
		nets, serr = loadNets(s)
	}
	var (
		notes []string
		ni    *NetInfo
		table []neigh
		fp    netFP
		key   string
		place string
		ifc   string
	)
	if *ref != "" {
		if serr != nil {
			fmt.Fprintln(w, "netcheck lan:", serr)
			return 1
		}
		k := findNet(nets, *ref)
		if k == nil {
			fmt.Fprintf(w, "netcheck lan: no network %q (see: netcheck place list)\n", *ref)
			return 1
		}
		fp, key, place = k.netFP, k.Key, k.Place
	} else {
		ni, table = lanScan(ctx)
		fp = fingerprint(ni, table)
		if key = fp.id(); key == "none" {
			fmt.Fprintln(w, "netcheck lan: no network")
			return 2
		}
		ifc = lanIface(ni)
		m := matchPlace(nets, fp)
		place = m.Name
		if *sweep {
			if (place == "" || m.Inferred) && !*force {
				fmt.Fprintln(w, "netcheck lan: not sweeping a network you haven't named, since it may be someone else's.\n  name it: netcheck place save NAME   or sweep anyway: --force")
				return 1
			}
			ips, err := sweepTargets(fp.LAN, ownIPs(ni))
			if err != nil {
				fmt.Fprintln(w, "netcheck lan: can't sweep:", err)
				return 1
			}
			sent := 0
			for _, ip := range ips {
				if !pause(ctx, lanGap/4) {
					break
				}
				lanPoke(ip)
				sent++
			}
			pause(ctx, 25*lanGap) // let the last replies arrive
			notes = append(notes, fmt.Sprintf("sweep: 1 datagram to each of %d addresses in %s", sent, fp.LAN))
			if sent < len(ips) {
				notes = append(notes, fmt.Sprintf("sweep stopped early: %d addresses not tried", len(ips)-sent))
			}
			if ctx.Err() == nil {
				_, table = lanScan(ctx)
			}
		}
	}

	lan, _ := netip.ParsePrefix(fp.LAN)
	ds, now := lanDevs{}, time.Now()
	silent := 0
	if *ref == "" {
		var live []neigh
		live, silent = onLAN(table, lan, ifc)
		for _, n := range live {
			src := "arp"
			if n.Fam == "6" {
				src = "ndp"
			}
			ds.see(n, src, now, now, 0)
			ds[n.MAC].Now = true
		}
	}
	if s != nil && serr == nil {
		serr = lanHistory(s, key, lan, ds)
	}
	if serr != nil {
		notes = append(notes, "no history: "+serr.Error())
	}

	devs := ds.list()
	var macs []string
	for _, d := range devs {
		if !d.Private {
			macs = append(macs, d.MAC)
		}
	}
	vendors, db := oui.Vendors(macs)
	if db == "" && len(macs) > 0 {
		notes = append(notes, "no vendor names: run netcheck oui update")
	}
	for _, d := range devs {
		d.Vendor = vendors[d.MAC]
		d.Roles = lanRoles(d.IPs, fp, ni)
	}

	if dns {
		return lanDNS(ctx, w, ni, fp, devs, *asJSON)
	}

	older := 0
	if !*all {
		shown := devs[:0:0]
		for _, d := range devs {
			if d.Now || now.Sub(d.Last) <= window {
				shown = append(shown, d)
			} else {
				older++
			}
		}
		devs = shown
	}
	if *names && len(devs) > 0 {
		if srv := lanServers(ni, fp); len(srv) == 0 || srv[0].skip != "" {
			notes = append(notes, "no LAN DNS server to ask for names")
		} else {
			got, note := lanNames(ctx, srv[0].ip, lanV4(devs))
			for _, d := range devs {
				for _, ip := range d.IPs {
					if got[ip] != "" {
						d.Name = got[ip]
						d.Sources = append(d.Sources, "ptr")
						break
					}
				}
			}
			notes = append(notes, note)
		}
	}
	code := 0
	if len(devs) == 0 {
		code = 1
	}
	if *asJSON {
		enc := json.NewEncoder(w)
		for _, d := range devs {
			_ = enc.Encode(d)
		}
		return code
	}
	writeLAN(w, fp, key, place, devs, now)
	if older > 0 {
		notes = append(notes, fmt.Sprintf("%d older: --since 7d or --all", older))
	}
	if silent > 0 {
		notes = append(notes, fmt.Sprintf("%d didn't answer when last asked for", silent))
	}
	for _, n := range notes {
		fmt.Fprintln(w, "  "+termsafe.Line(n))
	}
	return code
}

func writeLAN(w io.Writer, fp netFP, key, place string, devs []*lanDev, now time.Time) {
	live := 0
	for _, d := range devs {
		if d.Now {
			live++
		}
	}
	fmt.Fprintf(w, "lan %s · %s · %s · %d shown, %d in the table now\n", orDash(fp.LAN), orDash(place), termsafe.Line(key), len(devs), live)
	if len(devs) == 0 {
		return
	}
	fmt.Fprintf(w, "%-16s %-17s  %-20s %-24s %-12s %-10s %-10s %4s\n", "ip", "mac", "vendor", "name", "sources", "first", "last", "runs")
	for _, d := range devs {
		vendor := d.Vendor
		if d.Private {
			vendor = "private"
		}
		name := d.Name
		if len(d.Roles) > 0 {
			name = strings.TrimSpace(name + " (" + strings.Join(d.Roles, ",") + ")")
		}
		last := ageString(now.Sub(d.Last))
		if d.Now {
			last = "now"
		}
		fmt.Fprintf(w, "%-16s %-17s  %-20s %-24s %-12s %-10s %-10s %4d\n", d.IPs[0], d.MAC, trunc(orDash(termsafe.Line(vendor)), 20),
			trunc(orDash(termsafe.Line(name)), 24), strings.Join(d.Sources, ","), ageString(now.Sub(d.First)), last, d.Runs)
	}
}

// findNet: a place name, or an ID from `place list`. A place with several
// networks gives the most recent one.
func findNet(nets []knownNet, ref string) *knownNet {
	var best *knownNet
	for i := range nets {
		k := &nets[i]
		if k.Key == ref {
			return k
		}
		if k.Place != "" && strings.EqualFold(k.Place, ref) && (best == nil || k.Last.After(best.Last)) {
			best = k
		}
	}
	return best
}

// lanIface is the physical interface: behind a VPN, the DHCP one.
func lanIface(ni *NetInfo) string {
	if ni.GW4If != "" && !isTunnel(ni.GW4If) {
		return ni.GW4If
	}
	if ni.DHCP != nil {
		return ni.DHCP.Iface
	}
	return ni.GW6If
}

func ownIPs(ni *NetInfo) (out []string) {
	for _, i := range ni.Ifaces {
		for _, a := range i.Addrs {
			if p, err := netip.ParsePrefix(a); err == nil {
				out = append(out, p.Addr().String())
			}
		}
	}
	return out
}

func lanRoles(ips []string, fp netFP, ni *NetInfo) (roles []string) {
	is := func(ip string) bool { return ip != "" && slices.Contains(ips, ip) }
	if is(fp.GW) {
		roles = append(roles, "gateway")
	}
	if is(fp.DHCP) {
		roles = append(roles, "dhcp")
	}
	if ni != nil && ni.DHCP != nil && slices.ContainsFunc(ni.DHCP.DNS, is) {
		roles = append(roles, "dns")
	}
	return roles
}

func lanV4(devs []*lanDev) (ips []string) {
	for _, d := range devs {
		if a, err := netip.ParseAddr(d.IPs[0]); err == nil && a.Is4() {
			ips = append(ips, d.IPs[0])
		}
	}
	return ips
}
