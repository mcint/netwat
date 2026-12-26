package app

// Neighbour-table parsers (macOS `arp -an` / `ndp -an`, Linux `ip neigh`),
// gateway-name helpers and the arp phase's row builders. Platform-neutral.

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/mcint/netcheck/internal/oui"
)

type neigh struct {
	IP, MAC, Iface, State, Fam string // MAC "" = incomplete/failed
	Permanent, Router          bool
}

// parseArpDarwin: "? (192.168.42.1) at 2:0:0:0:0:1 on en0 ifscope [ethernet]".
func parseArpDarwin(out string) []neigh {
	var ns []neigh
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) < 6 || f[2] != "at" || f[4] != "on" {
			continue
		}
		n := neigh{IP: strings.Trim(f[1], "()"), Iface: f[5], Fam: "4"}
		if f[3] != "(incomplete)" {
			n.MAC = oui.NormMAC(f[3])
		}
		for _, x := range f[6:] {
			n.Permanent = n.Permanent || x == "permanent"
		}
		ns = append(ns, n)
	}
	return ns
}

// parseNdpDarwin: "Neighbor  Linklayer Address  Netif Expire  St Flgs Prbs".
func parseNdpDarwin(out string) []neigh {
	var ns []neigh
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) < 5 || f[0] == "Neighbor" {
			continue
		}
		ip, _, _ := strings.Cut(f[0], "%")
		n := neigh{IP: ip, Iface: f[2], Fam: "6", Permanent: f[3] == "permanent", State: f[4]}
		if f[1] != "(incomplete)" {
			n.MAC = oui.NormMAC(f[1])
		}
		if len(f) > 5 && strings.Contains(f[5], "R") {
			n.Router = true
		}
		ns = append(ns, n)
	}
	return ns
}

// parseIPNeigh: "192.168.1.1 dev wlan0 lladdr 02:… [router] REACHABLE".
func parseIPNeigh(out string) []neigh {
	var ns []neigh
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) < 3 {
			continue
		}
		a, err := netip.ParseAddr(f[0])
		if err != nil {
			continue
		}
		n := neigh{IP: f[0], Fam: "4"}
		if a.Is6() && !a.Is4In6() {
			n.Fam = "6"
		}
		for i := 1; i < len(f); i++ {
			switch f[i] {
			case "dev":
				if i+1 < len(f) {
					n.Iface, i = f[i+1], i+1
				}
			case "lladdr":
				if i+1 < len(f) {
					n.MAC, i = oui.NormMAC(f[i+1]), i+1
				}
			case "router":
				n.Router = true
			case "PERMANENT":
				n.Permanent, n.State = true, f[i]
			default:
				if strings.ToUpper(f[i]) == f[i] {
					n.State = f[i]
				}
			}
		}
		ns = append(ns, n)
	}
	return ns
}

// revName: the reverse-lookup name for an address ("" if it isn't one).
func revName(ip string) string {
	ip, _, _ = strings.Cut(ip, "%")
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ""
	}
	a = a.Unmap()
	if a.Is4() {
		b := a.As4()
		return fmt.Sprintf("%d.%d.%d.%d", b[3], b[2], b[1], b[0]) + ".in-addr.arpa"
	}
	const hx = "0123456789abcdef"
	b := a.As16()
	var sb strings.Builder
	for i := 15; i >= 0; i-- {
		sb.WriteByte(hx[b[i]&0xf])
		sb.WriteByte('.')
		sb.WriteByte(hx[b[i]>>4])
		sb.WriteByte('.')
	}
	return sb.String() + "ip6.arpa"
}

// parseDnsSD: the first PTR target from `dns-sd -q <rev> PTR` ("" for none).
func parseDnsSD(out string) string {
	for _, l := range strings.Split(out, "\n") {
		if name := dnsSDLine(l); name != "" {
			return name
		}
	}
	return ""
}

// dnsSDDone: the first PTR line settles it, positive or "No Such Record".
func dnsSDDone(l string) bool {
	f := strings.Fields(l)
	return len(f) >= 6 && f[1] == "Add" && f[5] == "PTR"
}

func dnsSDLine(l string) string {
	f := strings.Fields(l)
	// ts A/R flags if name type class rdata
	if len(f) < 8 || f[1] != "Add" || f[5] != "PTR" || strings.Contains(l, "No Such Record") {
		return ""
	}
	return f[7]
}

// gwView is everything the gateway row shows.
type gwView struct {
	fam, ip, iface, mac string
	vendor              string // "" when unknown or private
	ouiDB               string // the OUI database consulted, "" for none
	name, nameSrc       string // self-advertised name and where it came from
	domain              string // DHCP domain: the fallback hint
	nameSkipped         bool   // quick run: name lookups not attempted (check / -v)
}

func gatewayRow(g gwView) Result {
	x := Result{Section: "arp", Kind: "gateway", Fam: g.fam, Name: "gateway", Target: g.ip, Status: Info, Cmd: "arp -an"}
	if g.fam == "6" {
		x.Name, x.Cmd = "gateway v6", "ndp -an"
	}
	parts := []string{g.ip}
	switch {
	case g.mac != "":
		parts = append(parts, g.mac)
		switch {
		case oui.MACLocal(g.mac):
			parts = append(parts, "private")
		case g.vendor != "":
			parts = append(parts, oui.Prefix(g.mac)+" "+g.vendor)
		case g.ouiDB != "":
			parts = append(parts, oui.Prefix(g.mac)+" (unknown vendor)")
		default:
			parts = append(parts, oui.Prefix(g.mac)+" (no OUI database)")
			x.Cmd = "netcheck oui update"
		}
	case strings.HasPrefix(g.iface, "utun") || strings.HasPrefix(g.iface, "ipsec") || strings.HasPrefix(g.iface, "ppp"):
		parts = append(parts, "via "+g.iface+" (tunnel: no link-layer address)")
	default:
		x.Status = Warn
		parts = append(parts, "no MAC in the neighbour table (incomplete) on "+orDash(g.iface))
	}
	switch {
	case g.name != "":
		parts = append(parts, strings.TrimSuffix(g.name, ".")+" ("+g.nameSrc+")")
	case g.nameSkipped:
		parts = append(parts, "name: -v")
	case g.domain != "":
		parts = append(parts, "no name answered · DHCP domain "+g.domain)
	}
	x.Detail = strings.Join(parts, " · ")
	return x
}

// neighRows: one row per neighbour (-v), v4 then v6, in address order.
// Permanent entries (own addresses, multicast, tunnels) and broadcast are left
// to the raw table; private MACs get no vendor (the OUI is meaningless).
func neighRows(ns []neigh, vendors map[string]string, no4, no6 bool) []Result {
	var keep []neigh
	for _, n := range ns {
		if n.Permanent || n.MAC == "ff:ff:ff:ff:ff:ff" || (n.MAC != "" && oui.MACMulticast(n.MAC)) || (no6 && n.Fam == "6") || (no4 && n.Fam == "4") {
			continue
		}
		keep = append(keep, n)
	}
	sort.SliceStable(keep, func(i, j int) bool {
		if keep[i].Fam != keep[j].Fam {
			return keep[i].Fam < keep[j].Fam
		}
		a, _ := netip.ParseAddr(keep[i].IP)
		b, _ := netip.ParseAddr(keep[j].IP)
		return a.Less(b)
	})
	var out []Result
	for _, n := range keep {
		x := Result{Section: "arp", Kind: "neigh", Fam: n.Fam, Name: n.IP, Target: n.IP, Status: Info, Cmd: "arp -an"}
		if n.Fam == "6" {
			x.Cmd = "ndp -an"
		}
		var parts []string
		switch {
		case n.MAC == "":
			parts = append(parts, "(incomplete)")
		case oui.MACLocal(n.MAC):
			parts = append(parts, n.MAC, "private")
		case vendors[n.MAC] != "":
			parts = append(parts, n.MAC, oui.Prefix(n.MAC)+" "+vendors[n.MAC])
		default:
			parts = append(parts, n.MAC)
		}
		parts = append(parts, n.Iface)
		if n.State != "" {
			parts = append(parts, n.State)
		}
		if n.Router {
			parts = append(parts, "router")
		}
		x.Detail = strings.Join(parts, " · ")
		out = append(out, x)
	}
	return out
}
