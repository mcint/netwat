package main

import (
	"strings"
	"testing"
)

const scutilSample = `DNS configuration

resolver #1
  search domain[0] : lan
  nameserver[0] : 192.168.1.1
  if_index : 14 (en0)
  flags    : Request A records
  reach    : 0x00020002 (Reachable,Directly Reachable Address)

resolver #2
  domain   : local
  options  : mdns
  timeout  : 5
  flags    : Request A records
  reach    : 0x00000000 (Not Reachable)
  order    : 300000

resolver #3
  domain   : tail1234.ts.net
  nameserver[0] : 100.100.100.100
  if_index : 23 (utun8)
  flags    : Supplemental, Request A records
  order    : 102800

DNS configuration (for scoped queries)

resolver #1
  search domain[0] : lan
  nameserver[0] : 192.168.1.1
  if_index : 14 (en0)
  flags    : Scoped, Request A records
`

const getpacketSample = `op = BOOTREPLY
htype = 1
yiaddr = 192.168.1.23
Options count is 8
dhcp_message_type (uint8): ACK 0x5
server_identifier (ip): 192.168.1.1
lease_time (uint32): 0x15180
subnet_mask (ip): 255.255.255.0
router (ip_mult): {192.168.1.1}
domain_name_server (ip_mult): {192.168.1.1, 9.9.9.9}
domain_name (string): lan
captive_portal_url (string): https://portal.example/
end (none):
`

const routeSample = `   route to: default
destination: default
       mask: default
    gateway: 192.168.1.1
  interface: en0
      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>
`

func TestScutil(t *testing.T) {
	got := parseScutilDNS(scutilSample, false)
	want := []string{"default → 192.168.1.1 · search lan (en0)", "tail1234.ts.net → 100.100.100.100 (utun8)"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("got %q", got)
	}
	if v := parseScutilDNS(scutilSample, true); len(v) != 4 {
		t.Fatalf("verbose got %d: %q", len(v), v)
	}
}

func TestGetpacket(t *testing.T) {
	d := parseGetpacket(getpacketSample, true)
	if d == nil || strings.Join(d.DNS, ",") != "192.168.1.1,9.9.9.9" || d.Domain != "lan" ||
		d.Server != "192.168.1.1" || d.Lease != "24h0m0s" || d.Router != "192.168.1.1" {
		t.Fatalf("got %+v", d)
	}
	if len(d.Extra) != 2 { // subnet_mask, captive_portal_url
		t.Fatalf("extra %q", d.Extra)
	}
	if parseGetpacket("", false) != nil {
		t.Fatal("empty should be nil")
	}
}

func TestRouteGet(t *testing.T) {
	gw, ifc := parseRouteGet(routeSample)
	if gw != "192.168.1.1" || ifc != "en0" {
		t.Fatal(gw, ifc)
	}
}
