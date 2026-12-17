//go:build darwin

package main

import (
	"context"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
)

func pingArgv(host string, v6 bool, secs int) []string {
	if v6 {
		return []string{"ping6", "-n", "-c", "1", host} // bounded by context
	}
	return []string{"ping", "-n", "-c", "1", "-t", strconv.Itoa(secs), host}
}

func platformNet(ctx context.Context, ni *NetInfo, verbose bool) {
	var r4, r6, scd string
	var wg sync.WaitGroup
	wg.Add(3)
	go func() { defer wg.Done(); r4 = sh(ctx, "route", "-n", "get", "default") }()
	go func() { defer wg.Done(); r6 = sh(ctx, "route", "-n", "get", "-inet6", "default") }()
	go func() { defer wg.Done(); scd = sh(ctx, "scutil", "--dns") }()
	wg.Wait()

	ni.GW4, ni.GW4If = parseRouteGet(r4)
	ni.GW6, ni.GW6If = parseRouteGet(r6)
	ni.DNSLines = append(parseScutilDNS(scd, verbose), etcResolverDir()...)

	wg.Add(2)
	go func() {
		defer wg.Done()
		// default route may be a VPN utun; the DHCP lease lives on the physical iface
		for _, ifc := range uniq(ni.GW4If, "en0", "en1") {
			if ifc == "" || strings.HasPrefix(ifc, "utun") {
				continue
			}
			if d := parseGetpacket(sh(ctx, "ipconfig", "getpacket", ifc), verbose); d != nil {
				d.Iface = ifc
				ni.DHCP = d
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		if ni.GW4 != "" {
			if m := arpRe.FindStringSubmatch(sh(ctx, "arp", "-n", ni.GW4)); m != nil {
				ni.GWMAC = m[1]
			}
		}
	}()
	wg.Wait()
	phys := ni.GW4If
	if (phys == "" || isTunnel(phys)) && ni.DHCP != nil {
		phys = ni.DHCP.Iface
	}
	if phys != "" {
		ni.Metered = expensiveIf(sh(ctx, "ifconfig", "-v", phys))
	}
}

var arpRe = regexp.MustCompile(` at ([0-9a-fA-F:]{11,17}) `)

func etcResolverDir() []string {
	files, _ := filepath.Glob("/etc/resolver/*")
	var out []string
	for _, f := range files {
		ns, _ := readResolvConf(f)
		out = append(out, "/etc/resolver/"+filepath.Base(f)+" → "+orDash(strings.Join(ns, ", ")))
	}
	return out
}

func uniq(xs ...string) []string {
	seen := map[string]bool{}
	var out []string
	for _, x := range xs {
		if !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	return out
}
