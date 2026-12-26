package app

// arp: the neighbour table and the gateway's identity (MAC, OUI vendor,
// private-MAC bit, self-advertised name). The full table commands run every
// time so history keeps them; the default view shows only the gateway rows.

import (
	"context"
	"os/exec"
	"runtime"
	"strings"
	"sync"

	"github.com/mcint/netcheck/internal/dnswire"
	"github.com/mcint/netcheck/internal/oui"
)

func (r *Runner) arp(ctx context.Context, ni *NetInfo) {
	r.spawnIn("arp", func() {
		for _, x := range r.arpRows(ctx, ni) {
			r.emit(x)
		}
	})
}

func (r *Runner) arpRows(ctx context.Context, ni *NetInfo) []Result {
	if ni == nil {
		ni = &NetInfo{}
	}
	var (
		table         []neigh
		name, nameSrc string
		wg            sync.WaitGroup
	)
	// filters (arp:gw, arp:4, arp:IP) pick gateway rows; the neighbour table is unfiltered
	gw6ip, _, _ := strings.Cut(ni.GW6, "%")
	want4 := r.o.want("arp", probeAttrs{fam: "4", class: "gateway", target: ni.GW4}) && !r.o.No4
	want6 := r.o.want("arp", probeAttrs{fam: "6", class: "gateway", target: gw6ip})
	wg.Add(1)
	go func() { defer wg.Done(); table = neighTable(ctx) }()
	// gateway name lookups (PTR, mDNS) can each wait the whole cap when nothing
	// answers: only in the deep run (check / -v); quick stays local and instant
	if ni.GW4 != "" && !isTunnel(ni.GW4If) && want4 && deepSources(r.o) {
		wg.Add(1)
		go func() { defer wg.Done(); name, nameSrc = r.gatewayName(ctx, ni) }()
	}
	wg.Wait()

	lookup := func(ip, fam string) neigh {
		ip, _, _ = strings.Cut(ip, "%")
		for _, n := range table {
			if n.IP == ip && n.Fam == fam {
				return n
			}
		}
		return neigh{}
	}
	var gws []gwView
	if ni.GW4 != "" && want4 {
		g := gwView{fam: "4", ip: ni.GW4, iface: ni.GW4If, name: name, nameSrc: nameSrc, nameSkipped: !deepSources(r.o)}
		if n := lookup(ni.GW4, "4"); n.MAC != "" {
			g.mac = n.MAC
		} else if ni.GWMAC != "" {
			g.mac = oui.NormMAC(ni.GWMAC)
		}
		if ni.DHCP != nil {
			g.domain = ni.DHCP.Domain
		}
		gws = append(gws, g)
	}
	if ni.GW6 != "" && !r.o.No6 && want6 {
		gws = append(gws, gwView{fam: "6", ip: gw6ip, iface: ni.GW6If, mac: lookup(ni.GW6, "6").MAC})
	}

	var macs []string
	for _, g := range gws {
		if g.mac != "" && !oui.MACLocal(g.mac) {
			macs = append(macs, g.mac)
		}
	}
	if r.o.V >= 1 {
		for _, n := range table {
			if n.MAC != "" && !oui.MACLocal(n.MAC) && !oui.MACMulticast(n.MAC) {
				macs = append(macs, n.MAC)
			}
		}
	}
	vendors, db := oui.Vendors(macs)

	var out []Result
	if ni.GW4 == "" && want4 {
		out = append(out, Result{Section: "arp", Kind: "gateway", Fam: "4", Name: "gateway", Status: Skip,
			Detail: "no IPv4 default route", Cmd: "route -n get default"})
	}
	for _, g := range gws {
		g.vendor, g.ouiDB = vendors[g.mac], db
		x := gatewayRow(g)
		if !deepSources(r.o) && g.fam == "4" && !strings.HasPrefix(x.Cmd, "netcheck oui") {
			x.Cmd = "netcheck arp -v" // the name lookups
		}
		out = append(out, x)
	}
	if r.o.V >= 1 {
		out = append(out, neighRows(table, vendors, r.o.No4, r.o.No6)...)
	}
	return out
}

func isTunnel(ifc string) bool {
	for _, p := range []string{"utun", "ipsec", "ppp", "tun", "wg"} {
		if strings.HasPrefix(ifc, p) {
			return true
		}
	}
	return false
}

// neighTable runs the platform's full neighbour-table commands.
func neighTable(ctx context.Context) []neigh {
	if runtime.GOOS != "darwin" {
		return parseIPNeigh(sh(ctx, "ip", "neigh"))
	}
	var a, n string
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); a = sh(ctx, "arp", "-an") }()
	go func() { defer wg.Done(); n = sh(ctx, "ndp", "-an") }()
	wg.Wait()
	return append(parseArpDarwin(a), parseNdpDarwin(n)...)
}

// gatewayName asks, concurrently and within the probe cap, for the gateway's
// self-advertised name: PTR via the DHCP-offered DNS server (then the gateway
// itself as a resolver), and the mDNS reverse lookup. The first answer wins.
// A lenient wire query is used rather than net.Resolver, which discards the
// PTR reply of at least one real home router.
func (r *Runner) gatewayName(ctx context.Context, ni *NetInfo) (name, src string) {
	rev := revName(ni.GW4)
	if rev == "" {
		return "", ""
	}
	cctx, cancel := context.WithTimeout(ctx, r.o.Timeout)
	defer cancel()
	type ans struct{ name, src string }
	ch := make(chan ans, 2)
	var wg sync.WaitGroup

	var servers []string
	if ni.DHCP != nil && len(ni.DHCP.DNS) > 0 {
		servers = append(servers, ni.DHCP.DNS[0])
	}
	if len(servers) == 0 || servers[0] != ni.GW4 {
		servers = append(servers, ni.GW4)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for _, s := range servers {
			if m, err := dnswire.Exchange(cctx, s, rev, dnswire.TypePTR, dnswire.ClassIN); err == nil {
				if n := m.Ptr(rev); n != "" {
					ch <- ans{n, "ptr @" + s}
					return
				}
			}
			if cctx.Err() != nil {
				break
			}
		}
		ch <- ans{}
	}()
	n := 1
	if _, err := exec.LookPath("dns-sd"); err == nil && runtime.GOOS == "darwin" {
		n++
		wg.Add(1)
		go func() {
			defer wg.Done()
			out := shUntil(cctx, r.o.Timeout, dnsSDDone, "dns-sd", "-q", rev, "PTR")
			ch <- ans{parseDnsSD(out), "mdns"}
		}()
	}
	defer wg.Wait() // after cancel (deferred later, runs first): the losers exit promptly
	defer cancel()
	for i := 0; i < n; i++ {
		if a := <-ch; a.name != "" {
			return a.name, a.src
		}
	}
	return "", ""
}
