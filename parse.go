package main

// Platform-neutral parsers for macOS tool output, kept here so they can be tested anywhere.

import (
	"regexp"
	"strconv"
	"strings"
	"time"
)

func parseRouteGet(out string) (gw, ifc string) {
	for _, l := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(l), ":")
		if !ok {
			continue
		}
		switch strings.TrimSpace(k) {
		case "gateway":
			gw = strings.TrimSpace(v)
		case "interface":
			ifc = strings.TrimSpace(v)
		}
	}
	return
}

var optRe = regexp.MustCompile(`^(\w+) \(([^)]*)\): (.*)$`)

// parseGetpacket reads `ipconfig getpacket <if>`: the DHCP ACK as offered.
func parseGetpacket(out string, verbose bool) *DHCP {
	if !strings.Contains(out, "Options") {
		return nil
	}
	d := &DHCP{}
	for _, l := range strings.Split(out, "\n") {
		m := optRe.FindStringSubmatch(strings.TrimSpace(l))
		if m == nil {
			continue
		}
		k, v := m[1], strings.Trim(m[3], "{} ")
		switch k {
		case "domain_name_server":
			for _, s := range strings.Split(v, ",") {
				if s = strings.TrimSpace(s); s != "" {
					d.DNS = append(d.DNS, s)
				}
			}
		case "domain_name":
			d.Domain = v
		case "server_identifier":
			d.Server = v
		case "router":
			d.Router = v
		case "lease_time":
			if n, err := strconv.ParseInt(strings.TrimPrefix(v, "0x"), 16, 64); err == nil {
				d.Lease = (time.Duration(n) * time.Second).String()
			}
		case "dhcp_message_type", "end":
		default:
			if verbose {
				d.Extra = append(d.Extra, k+" = "+v)
			}
		}
	}
	return d
}

// parseScutilDNS condenses `scutil --dns` into "domain → nameservers (iface)".
// Non-verbose: skips scoped duplicates and nameserver-less mDNS resolvers.
func parseScutilDNS(out string, verbose bool) []string {
	type blk struct {
		ns, search  []string
		domain, ifc string
		mdns        bool
	}
	var (
		lines  []string
		seen   = map[string]bool{}
		b      *blk
		scoped bool
	)
	flush := func() {
		if b == nil {
			return
		}
		defer func() { b = nil }()
		if !verbose && (len(b.ns) == 0 || scoped) {
			return
		}
		label := "default"
		if b.domain != "" {
			label = b.domain
		}
		s := label + " → " + orDash(strings.Join(b.ns, ", "))
		if len(b.search) > 0 {
			s += " · search " + strings.Join(b.search, " ")
		}
		if b.ifc != "" {
			s += " (" + b.ifc + ")"
		}
		if b.mdns {
			s += " [mdns]"
		}
		if scoped {
			s = "scoped " + s
		}
		if !seen[s] {
			seen[s] = true
			lines = append(lines, s)
		}
	}
	for _, l := range strings.Split(out, "\n") {
		t := strings.TrimSpace(l)
		switch {
		case strings.HasPrefix(t, "DNS configuration (for scoped"):
			flush()
			scoped = true
			continue
		case strings.HasPrefix(t, "resolver #"):
			flush()
			b = &blk{}
			continue
		}
		if b == nil {
			continue
		}
		k, v, ok := strings.Cut(t, ":")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		switch {
		case strings.HasPrefix(k, "nameserver"):
			b.ns = append(b.ns, v)
		case strings.HasPrefix(k, "search domain"):
			b.search = append(b.search, v)
		case k == "domain":
			b.domain = v
		case k == "if_index":
			if i, j := strings.Index(v, "("), strings.Index(v, ")"); i >= 0 && j > i {
				b.ifc = v[i+1 : j]
			}
		case k == "options" && strings.Contains(v, "mdns"):
			b.mdns = true
		}
	}
	flush()
	return lines
}
