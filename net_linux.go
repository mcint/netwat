//go:build linux

package main

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

func pingArgv(host string, v6 bool, secs int) []string {
	if v6 {
		return []string{"ping", "-6", "-n", "-c", "1", "-W", strconv.Itoa(secs), host}
	}
	return []string{"ping", "-n", "-c", "1", "-W", strconv.Itoa(secs), host}
}

var (
	viaRe   = regexp.MustCompile(`default(?: via (\S+))?(?: dev (\S+))?`)
	neighRe = regexp.MustCompile(`lladdr ([0-9a-fA-F:]{11,17})`)
)

func platformNet(ctx context.Context, ni *NetInfo, verbose bool) {
	if v, _ := os.ReadFile("/proc/version"); strings.Contains(strings.ToLower(string(v)), "microsoft") {
		ni.WSL = true
	}
	var r4, r6, rdns string
	var wg sync.WaitGroup
	wg.Add(3)
	go func() { defer wg.Done(); r4 = sh(ctx, "ip", "-4", "route", "show", "default") }()
	go func() { defer wg.Done(); r6 = sh(ctx, "ip", "-6", "route", "show", "default") }()
	go func() {
		defer wg.Done()
		for _, s := range ni.ResolvConf {
			if s == "127.0.0.53" {
				rdns = sh(ctx, "resolvectl", "dns")
			}
		}
	}()
	wg.Wait()

	if m := viaRe.FindStringSubmatch(r4); m != nil {
		ni.GW4, ni.GW4If = m[1], m[2]
	} else {
		ni.GW4, ni.GW4If = procNetRoute()
	}
	if m := viaRe.FindStringSubmatch(r6); m != nil {
		ni.GW6, ni.GW6If = m[1], m[2]
	}

	if t, err := os.Readlink("/etc/resolv.conf"); err == nil {
		ni.DNSLines = append(ni.DNSLines, "/etc/resolv.conf → "+t)
	}
	for _, l := range strings.Split(rdns, "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasSuffix(l, ":") {
			ni.DNSLines = append(ni.DNSLines, "resolved "+l)
		}
	}
	if ni.WSL {
		ni.DNSLines = append(ni.DNSLines, "WSL: resolv.conf generated unless /etc/wsl.conf sets generateResolvConf=false")
	}

	if ni.GW4 != "" {
		if m := neighRe.FindStringSubmatch(sh(ctx, "ip", "neigh", "show", ni.GW4)); m != nil {
			ni.GWMAC = m[1]
		}
	}
	if ni.GW4If != "" && !ni.WSL {
		ni.DHCP = linuxDHCP(ctx, ni.GW4If, verbose)
	}
}

// procNetRoute: fallback when iproute2 is missing.
func procNetRoute() (gw, ifc string) {
	b, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return
	}
	for _, l := range strings.Split(string(b), "\n")[1:] {
		f := strings.Fields(l)
		if len(f) < 3 || f[1] != "00000000" {
			continue
		}
		raw, err := hex.DecodeString(f[2])
		if err != nil || len(raw) != 4 {
			continue
		}
		var a [4]byte
		binary.LittleEndian.PutUint32(a[:], binary.BigEndian.Uint32(raw))
		return netip.AddrFrom4(a).String(), f[0]
	}
	return
}

// linuxDHCP tries systemd-networkd leases, then NetworkManager, then dhclient.
func linuxDHCP(ctx context.Context, ifc string, verbose bool) *DHCP {
	d := &DHCP{Iface: ifc}
	if it, err := net.InterfaceByName(ifc); err == nil {
		if b, err := os.ReadFile("/run/systemd/netif/leases/" + strconv.Itoa(it.Index)); err == nil {
			for _, l := range strings.Split(string(b), "\n") {
				k, v, ok := strings.Cut(l, "=")
				if !ok {
					continue
				}
				switch k {
				case "DNS":
					d.DNS = strings.Fields(v)
				case "DOMAINNAME":
					d.Domain = v
				case "SERVER_ADDRESS":
					d.Server = v
				case "ROUTER":
					d.Router = v
				case "LIFETIME":
					if n, err := strconv.Atoi(v); err == nil {
						d.Lease = (time.Duration(n) * time.Second).String()
					}
				}
			}
			return d
		}
	}
	if out := sh(ctx, "nmcli", "-t", "-f", "DHCP4", "device", "show", ifc); out != "" {
		for _, l := range strings.Split(out, "\n") {
			_, opt, ok := strings.Cut(l, ":")
			if !ok {
				continue
			}
			k, v, ok := strings.Cut(opt, " = ")
			if !ok {
				continue
			}
			switch k {
			case "domain_name_servers":
				d.DNS = strings.Fields(v)
			case "domain_name":
				d.Domain = v
			case "dhcp_server_identifier":
				d.Server = v
			case "routers":
				d.Router = v
			case "dhcp_lease_time":
				if n, err := strconv.Atoi(v); err == nil {
					d.Lease = (time.Duration(n) * time.Second).String()
				}
			default:
				if verbose {
					d.Extra = append(d.Extra, k+" = "+v)
				}
			}
		}
		return d
	}
	files, _ := filepath.Glob("/var/lib/dhcp/dhclient*" + ifc + "*.leases")
	for _, f := range files {
		b, _ := os.ReadFile(f)
		s := string(b)
		if i := strings.LastIndex(s, "option domain-name-servers "); i >= 0 {
			v := s[i+len("option domain-name-servers "):]
			v = v[:strings.IndexAny(v+";", ";")]
			for _, x := range strings.Split(v, ",") {
				d.DNS = append(d.DNS, strings.TrimSpace(x))
			}
			return d
		}
	}
	return nil
}
