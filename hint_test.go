package main

import "testing"

func TestHintFor(t *testing.T) {
	type c struct {
		x    Result
		arg  string
		want map[string]string // goos → hint
	}
	cases := []c{
		{Result{Kind: "tcp", Fam: "4", Target: "9.9.9.9:443"}, "",
			map[string]string{"darwin": "nc -vz -G2 9.9.9.9 443", "linux": "nc -vz -w2 9.9.9.9 443", "plan9": ""}},
		{Result{Kind: "tcp", Fam: "6", Target: "[2620:fe::fe]:443"}, "",
			map[string]string{"darwin": "nc -vz -G2 2620:fe::fe 443", "linux": "nc -vz -w2 2620:fe::fe 443"}},
		{Result{Kind: "icmp", Fam: "4", Target: "1.1.1.1"}, "",
			map[string]string{"darwin": "ping -c3 1.1.1.1", "linux": "ping -c3 1.1.1.1"}},
		{Result{Kind: "icmp", Fam: "6", Target: "fe80::1%en0"}, "",
			map[string]string{"darwin": "ping6 -c3 fe80::1%en0", "linux": "ping -6 -c3 fe80::1%en0"}},
		{Result{Kind: "captive"}, "",
			map[string]string{"darwin": "curl -sv http://captive.apple.com/hotspot-detect.html",
				"linux": "curl -sv http://captive.apple.com/hotspot-detect.html",
				"plan9": "curl -sv http://captive.apple.com/hotspot-detect.html"}},
		{Result{Kind: "lookup", Class: "public", Target: "9.9.9.9"}, "example.com",
			map[string]string{"darwin": "dig @9.9.9.9 example.com", "linux": "dig @9.9.9.9 example.com", "plan9": "dig @9.9.9.9 example.com"}},
		{Result{Kind: "lookup", Class: "public", Target: "9.9.9.9/tcp"}, "example.com",
			map[string]string{"darwin": "dig +tcp @9.9.9.9 example.com"}},
		{Result{Kind: "lookup", Class: "public", Target: "9.9.9.9", QType: "HTTPS"}, "example.com",
			map[string]string{"darwin": "dig @9.9.9.9 example.com HTTPS", "linux": "dig @9.9.9.9 example.com HTTPS"}},
		{Result{Kind: "lookup", Class: "public", Target: "9.9.9.9/tcp", QType: "TXT"}, "example.com",
			map[string]string{"darwin": "dig +tcp @9.9.9.9 example.com TXT"}},
		// DoT: kdig speaks it; DoH: stock macOS dig (9.10) has no +https, so curl with the query inline
		{Result{Kind: "lookup", Class: "public", Target: "9.9.9.9:853", Transport: "dot"}, "example.com",
			map[string]string{"darwin": "kdig +tls @9.9.9.9 example.com", "linux": "kdig +tls @9.9.9.9 example.com"}},
		{Result{Kind: "lookup", Class: "public", Target: "[2620:fe::fe]:853", Transport: "dot", QType: "HTTPS"}, "example.com",
			map[string]string{"darwin": "kdig +tls @2620:fe::fe example.com HTTPS"}},
		{Result{Kind: "lookup", Class: "public", Target: "9.9.9.9:443", Transport: "doh"}, "example.com",
			map[string]string{
				"darwin": "curl -s -H 'accept: application/dns-message' 'https://dns.quad9.net/dns-query?dns=AAABAAABAAAAAAAAB2V4YW1wbGUDY29tAAABAAE' | xxd",
				"linux":  "dig +https @dns.quad9.net example.com",
			}},
		{Result{Kind: "lookup", Class: "public", Target: "1.1.1.1:443", Transport: "doh", QType: "HTTPS"}, "example.com",
			map[string]string{"linux": "dig +https @cloudflare-dns.com example.com HTTPS"}},
		{Result{Kind: "lookup", Class: "system", Target: "os resolver", QType: "HTTPS"}, "example.com",
			map[string]string{"darwin": "dig example.com HTTPS", "linux": "dig example.com HTTPS"}},
		{Result{Kind: "lookup", Class: "system", Target: "os resolver", QType: "AAAA"}, "example.com",
			map[string]string{"darwin": "dscacheutil -q host -a name example.com", "linux": "getent ahosts example.com"}},
		{Result{Kind: "lookup", Class: "system", Target: "os resolver"}, "github.com",
			map[string]string{"darwin": "dscacheutil -q host -a name github.com", "linux": "getent ahosts github.com", "plan9": ""}},
		{Result{Kind: "canary", Class: "system", Target: "os resolver"}, canaryName,
			map[string]string{"darwin": "dscacheutil -q host -a name netcheck-canary.invalid"}},
		{Result{Kind: "canary", Class: "lan", Target: "192.168.1.1"}, canaryName,
			map[string]string{"darwin": "dig @192.168.1.1 netcheck-canary.invalid", "linux": "dig @192.168.1.1 netcheck-canary.invalid"}},
		{Result{Kind: "iface", Name: "en0"}, "en0",
			map[string]string{"darwin": "ifconfig en0", "linux": "ip addr show en0", "plan9": ""}},
		{Result{Kind: "route", Fam: "4"}, "",
			map[string]string{"darwin": "route -n get default", "linux": "ip route get 1.1.1.1"}},
		{Result{Kind: "route", Fam: "6"}, "",
			map[string]string{"darwin": "route -n get -inet6 default", "linux": "ip -6 route get 2606:4700:4700::1111"}},
		{Result{Kind: "dhcp"}, "en0",
			map[string]string{"darwin": "ipconfig getpacket en0", "linux": "nmcli -f DHCP4 device show en0"}},
		{Result{Kind: "dhcp"}, "",
			map[string]string{"darwin": "", "linux": ""}},
		{Result{Kind: "dnscfg"}, "",
			map[string]string{"darwin": "scutil --dns", "linux": "resolvectl status", "plan9": ""}},
		{Result{Kind: "something-new"}, "",
			map[string]string{"darwin": "", "linux": ""}},
	}
	for _, tc := range cases {
		for goos, want := range tc.want {
			if got := hintFor(goos, tc.x, tc.arg); got != want {
				t.Errorf("%s %s %q: got %q, want %q", goos, tc.x.Kind, tc.x.Target, got, want)
			}
		}
	}
}
