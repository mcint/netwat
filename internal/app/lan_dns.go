package app

// lan dns: what each LAN DNS server answers, and which names it knows
// (docs/specs/cli.md § lan). One query at a time, paced, and it gives up on a
// server that stops answering: home routers are easily overrun.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/mcint/netcheck/internal/dnswire"
	"github.com/mcint/netcheck/internal/termsafe"
)

const (
	lanAskCap  = time.Second // per query
	lanGiveUp  = 3           // timeouts in a row
	lanDNSName = "example.com"
)

var lanAsk = func(ctx context.Context, network, server, name string, qtype, qclass uint16) (*dnswire.Msg, error) {
	ctx, cancel := context.WithTimeout(ctx, lanAskCap)
	defer cancel()
	if qclass != dnswire.ClassIN {
		return dnswire.Exchange(ctx, server, name, qtype, qclass)
	}
	return dnswire.Query(ctx, network, server, name, qtype)
}

type lanServer struct {
	ip   string
	from []string // dhcp, resolv.conf, gateway
	skip string   // why it isn't asked
}

// lanServers: DHCP-offered first, then resolv.conf, then the gateway, which
// often runs a resolver without advertising it. Only on-link private servers
// are asked; the rest are listed with the reason.
func lanServers(ni *NetInfo, fp netFP) []lanServer {
	var out []lanServer
	lan, _ := netip.ParsePrefix(fp.LAN)
	add := func(ip, from string) {
		a, err := netip.ParseAddr(strings.TrimSpace(ip))
		if err != nil || a.IsLoopback() {
			return
		}
		ip = a.String()
		for i := range out {
			if out[i].ip == ip {
				if !slices.Contains(out[i].from, from) {
					out[i].from = append(out[i].from, from)
				}
				return
			}
		}
		sv := lanServer{ip: ip, from: []string{from}}
		if !a.IsPrivate() || !lan.IsValid() || !lan.Contains(a) {
			sv.skip = "not on this LAN"
		}
		out = append(out, sv)
	}
	if ni != nil {
		if ni.DHCP != nil {
			for _, s := range ni.DHCP.DNS {
				add(s, "dhcp")
			}
		}
		for _, s := range ni.ResolvConf {
			add(s, "resolv.conf")
		}
	}
	add(fp.GW, "gateway")
	var ask, skip []lanServer
	for _, s := range out {
		if s.skip == "" {
			ask = append(ask, s)
		} else {
			skip = append(skip, s)
		}
	}
	return append(ask, skip...)
}

// lanNames asks server for the name of each address, in order.
func lanNames(ctx context.Context, server string, ips []string) (names map[string]string, note string) {
	names = map[string]string{}
	asked, misses := 0, 0
	for _, ip := range ips {
		if misses >= lanGiveUp || !pause(ctx, lanGap) {
			break
		}
		asked++
		rev := revName(ip)
		m, err := lanAsk(ctx, "udp", server, rev, dnswire.TypePTR, dnswire.ClassIN)
		if err != nil {
			misses++
			continue
		}
		misses = 0
		if n := strings.TrimSuffix(m.Ptr(rev), "."); n != "" {
			names[ip] = n
		}
	}
	note = fmt.Sprintf("names: @%s knows %d of %d addresses", server, len(names), asked)
	if asked < len(ips) {
		why := "out of time"
		if misses >= lanGiveUp {
			why = fmt.Sprintf("%d timeouts in a row", lanGiveUp)
		}
		note += fmt.Sprintf("; stopped (%s), %d not asked", why, len(ips)-asked)
	}
	return names, note
}

type lanDNSReport struct {
	Server  string            `json:"server"`
	From    []string          `json:"from"`
	Skipped string            `json:"skipped,omitempty"`
	Checks  []lanDNSCheck     `json:"checks,omitempty"`
	Names   map[string]string `json:"names,omitempty"`
	Note    string            `json:"note,omitempty"`
}

type lanDNSCheck struct {
	What   string  `json:"what"`
	Answer string  `json:"answer"`
	OK     bool    `json:"ok"` // it replied, whatever it said
	MS     float64 `json:"ms"`
}

func lanDNS(ctx context.Context, w io.Writer, ni *NetInfo, fp netFP, devs []*lanDev, asJSON bool) int {
	servers := lanServers(ni, fp)
	code := 1
	ips := lanV4(devs)
	if !asJSON {
		fmt.Fprintf(w, "dns servers on %s\n", orDash(fp.LAN))
	}
	for _, sv := range servers {
		rep := lanDNSReport{Server: sv.ip, From: sv.from, Skipped: sv.skip}
		if sv.skip == "" {
			code = 0
			rep.ask(ctx, fp.Domain)
			if slices.ContainsFunc(rep.Checks, func(c lanDNSCheck) bool { return c.OK }) {
				rep.Names, rep.Note = lanNames(ctx, sv.ip, ips)
			} else {
				rep.Note = "no answer, so no names were asked for"
			}
		}
		if asJSON {
			_ = json.NewEncoder(w).Encode(rep)
		} else {
			rep.write(w, ips)
		}
	}
	if code == 1 && !asJSON {
		fmt.Fprintln(w, "  no DNS server on this LAN to ask")
	}
	return code
}

// ask runs the fixed questions, stopping if the server never answers.
func (rep *lanDNSReport) ask(ctx context.Context, domain string) {
	type q struct {
		what, network, name string
		qtype, qclass       uint16
	}
	qs := []q{
		{"udp " + lanDNSName, "udp", lanDNSName, dnswire.TypeA, dnswire.ClassIN},
		{"tcp " + lanDNSName, "tcp", lanDNSName, dnswire.TypeA, dnswire.ClassIN},
		{"version.bind", "udp", "version.bind", dnswire.TypeTXT, dnswire.ClassCH},
	}
	if domain = strings.TrimSuffix(domain, "."); domain != "" {
		qs = append(qs, q{"SOA " + domain, "udp", domain, dnswire.TypeSOA, dnswire.ClassIN},
			q{"NS " + domain, "udp", domain, dnswire.TypeNS, dnswire.ClassIN})
	}
	misses := 0
	for _, x := range qs {
		if misses >= lanGiveUp || !pause(ctx, lanGap) {
			return
		}
		t0 := time.Now()
		m, err := lanAsk(ctx, x.network, rep.Server, x.name, x.qtype, x.qclass)
		c := lanDNSCheck{What: x.what, MS: ms(time.Since(t0))}
		if m != nil {
			misses, c.OK = 0, true
			if c.Answer = m.Summary(x.qtype); c.Answer == "" {
				if c.Answer = dnswire.RCodeName(m.RCode); m.RCode == 0 {
					c.Answer = "no record"
				}
			}
		} else {
			misses++
			c.Answer = shortErr(ctx, err)
		}
		rep.Checks = append(rep.Checks, c)
	}
}

func (rep *lanDNSReport) write(w io.Writer, order []string) {
	fmt.Fprintf(w, "\n%s  (%s)\n", rep.Server, strings.Join(rep.From, ", "))
	if rep.Skipped != "" {
		fmt.Fprintf(w, "  skipped: %s\n", rep.Skipped)
		return
	}
	for _, c := range rep.Checks {
		fmt.Fprintf(w, "  %-22s %s  %.0fms\n", termsafe.Line(c.What), termsafe.Line(c.Answer), c.MS)
	}
	fmt.Fprintf(w, "  %s\n", rep.Note)
	for _, ip := range order {
		if n := rep.Names[ip]; n != "" {
			fmt.Fprintf(w, "    %-16s %s\n", ip, termsafe.Line(n))
		}
	}
}
