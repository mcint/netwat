package main

// wifi: the association as the OS reports it. macOS sources, in precedence
// order: `ipconfig getsummary <if>` (instant; SSID, BSSID, security), then
// `system_profiler SPAirPortDataType -json` (~3.7s on macOS 15; channel, PHY,
// signal, rate, country). `wdutil info` needs sudo and there is no sudo
// option yet, so it is never run. Linux: `iw`.

import (
	"context"
	"fmt"
	"os/exec"
	"runtime"
)

func (r *Runner) wifi(ctx context.Context) {
	r.spawnIn("wifi", func() {
		var rs []Result
		switch runtime.GOOS {
		case "darwin":
			rs = r.wifiDarwin(ctx)
		case "linux":
			rs = r.wifiLinux(ctx)
		default:
			rs = []Result{{Section: "wifi", Kind: "wifi", Name: "wifi", Status: Skip, Detail: "not supported on " + runtime.GOOS}}
		}
		for _, x := range rs {
			r.emit(x)
		}
	})
}

// deepSources: whether to spend time on slow or wait-prone sources
// (system_profiler ~4s; gateway PTR/mDNS name lookups): the long run or -v.
func deepSources(o *Opts) bool { return o.Profile == "all" || o.V >= 1 }

func wifiSlowSource(o *Opts) bool { return deepSources(o) }

func (r *Runner) wifiDarwin(ctx context.Context) []Result {
	// system_profiler is the slow one: start it first, give it twice the probe cap
	// (it still ends inside the run's 2×cap+2s deadline).
	spCap := 2 * r.o.Timeout
	type spRes struct {
		out      string
		timedOut bool
	}
	spc := make(chan spRes, 1)
	// ~3.7s: only in the long run (profile all) or when asked for detail (-v);
	// quick stays instant and hints at system_profiler instead.
	slow := wifiSlowSource(r.o)
	if slow {
		go func() {
			out, to := shCap(ctx, spCap, "system_profiler", "SPAirPortDataType", "-json")
			spc <- spRes{out, to}
		}()
	} else {
		spc <- spRes{}
	}

	var gs wifiInfo
	iface := ""
	for _, ifc := range []string{"en0", "en1"} {
		if w, ok := parseGetsummary(sh(ctx, "ipconfig", "getsummary", ifc)); ok {
			gs, iface = w, ifc
			gs.Iface = ifc
			break
		}
	}
	sp := <-spc
	var spw wifiInfo
	spOK := false
	for _, ifc := range []string{iface, "en0", "en1"} {
		if ifc == "" {
			continue
		}
		if spw, spOK = parseSPAirport(sp.out, ifc); spOK {
			iface = ifc
			break
		}
	}
	if iface == "" {
		x := Result{Section: "wifi", Kind: "wifi", Name: "wifi", Status: Skip, Detail: "no Wi-Fi interface",
			Cmd: "networksetup -listallhardwareports"}
		if sp.timedOut {
			x.Detail += fmt.Sprintf(" (system_profiler timed out at %v)", spCap)
		}
		return []Result{x}
	}
	cmd := "ipconfig getsummary " + iface
	if !slow || (spOK && spw.Channel != "") {
		cmd = "system_profiler SPAirPortDataType"
	}
	rs := wifiRows(mergeWifi(gs, spw), r.o.V, cmd)
	if sp.timedOut && len(rs) > 0 {
		rs[0].Detail += fmt.Sprintf("  (system_profiler timed out at %v: channel/signal need -t %v)", spCap, r.o.Timeout+r.o.Timeout/2)
	}
	return rs
}

func (r *Runner) wifiLinux(ctx context.Context) []Result {
	skip := func(d string) []Result {
		return []Result{{Section: "wifi", Kind: "wifi", Name: "wifi", Status: Skip, Detail: d, Cmd: "iw dev"}}
	}
	if _, err := exec.LookPath("iw"); err != nil {
		return skip("no iw (install iw for Wi-Fi details)")
	}
	devs := parseIwDev(sh(ctx, "iw", "dev"))
	if len(devs) == 0 {
		return skip("no Wi-Fi interface")
	}
	var rs []Result
	for _, d := range devs {
		link := parseIwLink(sh(ctx, "iw", "dev", d.Iface, "link"))
		link.Iface = d.Iface
		rs = append(rs, wifiRows(mergeWifi(link, d), r.o.V, "iw dev "+d.Iface+" link")...)
	}
	return rs
}
