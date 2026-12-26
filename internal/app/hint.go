package app

// Hints (docs/specs/cli.md § Output): the stock command that inspects a row
// deeper, carried in Result.Cmd. The printer decides whether to show it.

import (
	"encoding/base64"
	"net"
	"net/url"
	"strings"

	"github.com/mcint/netcheck/internal/dnswire"
)

// hintFor returns the hint for row x on goos ("" when there is none). arg is
// the queried name for lookup/canary rows and the interface for iface/dhcp rows.
func hintFor(goos string, x Result, arg string) string {
	darwin, linux := goos == "darwin", goos == "linux"
	switch x.Kind {
	case "tcp":
		host, port, err := net.SplitHostPort(x.Target)
		if err != nil {
			host, port = x.Target, "443"
		}
		switch {
		case darwin:
			return "nc -vz -G2 " + host + " " + port
		case linux:
			return "nc -vz -w2 " + host + " " + port
		}
	case "icmp":
		switch {
		case darwin && x.Fam == "6":
			return "ping6 -c3 " + x.Target
		case linux && x.Fam == "6":
			return "ping -6 -c3 " + x.Target
		case darwin || linux:
			return "ping -c3 " + x.Target
		}
	case "captive":
		return "curl -sv http://captive.apple.com/hotspot-detect.html"
	case "lookup", "canary":
		qt := ""
		if x.QType != "" {
			qt = " " + x.QType
		}
		if x.Class == "system" {
			switch {
			case qt != "" && x.QType != "A" && x.QType != "AAAA":
				return "dig " + arg + qt // getaddrinfo can't ask: the system's resolv.conf servers can
			case darwin:
				return "dscacheutil -q host -a name " + arg
			case linux:
				return "getent ahosts " + arg
			}
			return ""
		}
		switch x.Transport {
		case "dot":
			ip, _, _ := net.SplitHostPort(x.Target)
			return "kdig +tls @" + ip + " " + arg + qt
		case "doh":
			ip, _, _ := net.SplitHostPort(x.Target)
			u := encEndpoints[ip].doh
			if u == "" {
				return ""
			}
			if linux { // dig 9.18+ speaks DoH; macOS ships 9.10
				pu, _ := url.Parse(u)
				return "dig +https @" + pu.Hostname() + " " + arg + qt
			}
			code, _, ok := dnswire.LookupType(x.QType)
			if !ok {
				code = dnswire.TypeA
			}
			q, err := dnswire.BuildQuery(0, arg, code, dnswire.ClassIN)
			if err != nil {
				return ""
			}
			return "curl -s -H 'accept: application/dns-message' '" + u + "?dns=" + base64.RawURLEncoding.EncodeToString(q) + "' | xxd"
		}
		server, tcp := strings.CutSuffix(x.Target, "/tcp")
		if tcp {
			return "dig +tcp @" + server + " " + arg + qt
		}
		return "dig @" + server + " " + arg + qt
	case "iface":
		switch {
		case darwin:
			return "ifconfig " + arg
		case linux:
			return "ip addr show " + arg
		}
	case "route":
		switch {
		case darwin && x.Fam == "6":
			return "route -n get -inet6 default"
		case darwin:
			return "route -n get default"
		case linux && x.Fam == "6":
			return "ip -6 route get 2606:4700:4700::1111"
		case linux:
			return "ip route get 1.1.1.1"
		}
	case "dhcp":
		switch {
		case arg == "":
		case darwin:
			return "ipconfig getpacket " + arg
		case linux:
			return "nmcli -f DHCP4 device show " + arg
		}
	case "dnscfg":
		switch {
		case darwin:
			return "scutil --dns"
		case linux:
			return "resolvectl status"
		}
	}
	return ""
}
