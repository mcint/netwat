package main

// Wi-Fi parsers: macOS `ipconfig getsummary <if>` and `system_profiler
// SPAirPortDataType -json`, Linux `iw dev` and `iw dev <if> link`. Platform-
// neutral so the fixtures in testdata/ run everywhere.

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// redacted marks an SSID/BSSID that macOS withheld (no Location Services).
const redacted = "<redacted>"

type wifiInfo struct {
	Iface, SSID, BSSID   string
	Channel, Band, Width string // "11", "2.4GHz", "20MHz"
	PHY                  string
	RSSI, Noise          int // dBm; 0 = unknown
	Rate, MCS            string
	Security, Country    string
	Associated           bool
}

// parseGetsummary reads the top-level keys of `ipconfig getsummary <if>`;
// ok=false unless the interface is Wi-Fi.
func parseGetsummary(out string) (w wifiInfo, ok bool) {
	depth := 0
	for _, l := range strings.Split(out, "\n") {
		t := strings.TrimSpace(l)
		if depth == 1 {
			if k, v, found := strings.Cut(t, " : "); found {
				v = strings.TrimSpace(v)
				switch k {
				case "InterfaceType":
					ok = v == "WiFi"
				case "SSID":
					w.SSID = v
				case "BSSID":
					w.BSSID = normMAC(v)
				case "Security":
					w.Security = strings.ReplaceAll(v, "_", "-")
				case "LinkStatusActive":
					w.Associated = v == "TRUE"
				}
			}
		}
		depth += strings.Count(t, "{") - strings.Count(t, "}")
	}
	return w, ok
}

// parseSPAirport picks iface's current network from system_profiler's JSON.
func parseSPAirport(out, iface string) (wifiInfo, bool) {
	var doc struct {
		Data []struct {
			Ifaces []struct {
				Name    string         `json:"_name"`
				Current map[string]any `json:"spairport_current_network_information"`
				Status  string         `json:"spairport_status_information"`
			} `json:"spairport_airport_interfaces"`
		} `json:"SPAirPortDataType"`
	}
	if json.Unmarshal([]byte(out), &doc) != nil {
		return wifiInfo{}, false
	}
	for _, d := range doc.Data {
		for _, it := range d.Ifaces {
			if it.Name != iface {
				continue
			}
			w := wifiInfo{Iface: iface, Associated: it.Status == "spairport_status_connected"}
			str := func(k string) string {
				switch v := it.Current[k].(type) {
				case string:
					return v
				case float64:
					return strconv.FormatFloat(v, 'f', -1, 64)
				}
				return ""
			}
			w.SSID = str("_name")
			w.PHY = str("spairport_network_phymode")
			w.Country = str("spairport_network_country_code")
			w.MCS = str("spairport_network_mcs")
			if r := str("spairport_network_rate"); r != "" {
				w.Rate = r + " Mbps"
			}
			w.Security = securityName(str("spairport_security_mode"))
			// "11 (2GHz, 20MHz)"
			if m := spChanRe.FindStringSubmatch(str("spairport_network_channel")); m != nil {
				w.Channel, w.Band, w.Width = m[1], bandName(m[2]), m[3]
			}
			// "-53 dBm / -87 dBm"
			if m := spSigRe.FindStringSubmatch(str("spairport_signal_noise")); m != nil {
				w.RSSI, _ = strconv.Atoi(m[1])
				w.Noise, _ = strconv.Atoi(m[2])
			}
			return w, true
		}
	}
	return wifiInfo{}, false
}

var (
	spChanRe = regexp.MustCompile(`^(\d+)\s*\((\d+(?:\.\d+)?GHz)(?:,\s*(\d+MHz))?\)`)
	spSigRe  = regexp.MustCompile(`(-?\d+)\s*dBm\s*/\s*(-?\d+)\s*dBm`)
)

func bandName(b string) string {
	if b == "2GHz" {
		return "2.4GHz"
	}
	return b
}

// securityName: "spairport_security_mode_wpa2_personal" → "WPA2 Personal".
// macOS 15 misspells some keys as "pairport_…".
func securityName(s string) string {
	if s == "" {
		return ""
	}
	_, s, _ = strings.Cut(s, "security_mode_")
	parts := strings.Split(s, "_")
	for i, p := range parts {
		if strings.HasPrefix(p, "wpa") || strings.HasPrefix(p, "wep") {
			parts[i] = strings.ToUpper(p)
		} else if p != "" {
			parts[i] = strings.ToUpper(p[:1]) + p[1:]
		}
	}
	return strings.Join(parts, " ")
}

// mergeWifi fills a's empty (or redacted) fields from b: a's sources win.
func mergeWifi(a, b wifiInfo) wifiInfo {
	fill := func(dst *string, src string) {
		if *dst == "" || (*dst == redacted && src != "") {
			*dst = src
		}
	}
	fill(&a.Iface, b.Iface)
	fill(&a.SSID, b.SSID)
	fill(&a.BSSID, b.BSSID)
	fill(&a.Channel, b.Channel)
	fill(&a.Band, b.Band)
	fill(&a.Width, b.Width)
	fill(&a.PHY, b.PHY)
	fill(&a.Rate, b.Rate)
	fill(&a.MCS, b.MCS)
	fill(&a.Security, b.Security)
	fill(&a.Country, b.Country)
	if a.RSSI == 0 {
		a.RSSI, a.Noise = b.RSSI, b.Noise
	}
	a.Associated = a.Associated || b.Associated
	return a
}

// parseIwDev lists managed interfaces from `iw dev` with what it shows inline.
func parseIwDev(out string) []wifiInfo {
	var ws []wifiInfo
	var cur *wifiInfo
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) < 2 {
			continue
		}
		switch f[0] {
		case "Interface":
			ws = append(ws, wifiInfo{Iface: f[1]})
			cur = &ws[len(ws)-1]
		case "ssid":
			if cur != nil {
				cur.SSID = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(l), "ssid"))
			}
		case "channel":
			if cur != nil {
				cur.Channel = f[1]
				if m := iwWidthRe.FindStringSubmatch(l); m != nil {
					cur.Width = m[1] + "MHz"
				}
				if m := iwFreqRe.FindStringSubmatch(l); m != nil {
					if mhz, err := strconv.Atoi(m[1]); err == nil {
						_, cur.Band = freqChannel(mhz)
					}
				}
			}
		case "type":
			if cur != nil && f[1] != "managed" {
				ws, cur = ws[:len(ws)-1], nil
			}
		}
	}
	return ws
}

var (
	iwWidthRe = regexp.MustCompile(`width: (\d+) MHz`)
	iwFreqRe  = regexp.MustCompile(`\((\d+) MHz\)`)
	iwRateRe  = regexp.MustCompile(`^([\d.]+) MBit/s`)
)

// parseIwLink reads `iw dev <if> link`.
func parseIwLink(out string) wifiInfo {
	var w wifiInfo
	for _, l := range strings.Split(out, "\n") {
		t := strings.TrimSpace(l)
		if strings.HasPrefix(t, "Connected to ") {
			w.Associated = true
			if f := strings.Fields(t); len(f) >= 3 {
				w.BSSID = normMAC(f[2])
			}
			continue
		}
		k, v, ok := strings.Cut(t, ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch k {
		case "SSID":
			w.SSID = v
		case "freq":
			if mhz, err := strconv.ParseFloat(v, 64); err == nil {
				w.Channel, w.Band = freqChannel(int(mhz))
			}
		case "signal":
			w.RSSI, _ = strconv.Atoi(strings.Fields(v + " x")[0])
		case "tx bitrate":
			if m := iwRateRe.FindStringSubmatch(v); m != nil {
				r, _ := strconv.ParseFloat(m[1], 64)
				w.Rate = strconv.FormatFloat(r, 'f', -1, 64) + " Mbps"
			}
		}
	}
	return w
}

// freqChannel maps a centre frequency in MHz to (channel, band).
func freqChannel(mhz int) (string, string) {
	switch {
	case mhz == 2484:
		return "14", "2.4GHz"
	case mhz >= 2412 && mhz < 2484:
		return strconv.Itoa((mhz - 2407) / 5), "2.4GHz"
	case mhz >= 5955 && mhz <= 7115:
		return strconv.Itoa((mhz - 5950) / 5), "6GHz"
	case mhz >= 5000 && mhz < 5955:
		return strconv.Itoa((mhz - 5000) / 5), "5GHz"
	}
	return "", ""
}

// normMAC: lowercase, two hex digits per octet ("2:0:0:0:0:1" → "02:00:00:00:00:01").
// Anything that isn't six octets passes through unchanged.
func normMAC(s string) string {
	p := strings.Split(strings.ToLower(strings.TrimSpace(s)), ":")
	if len(p) != 6 {
		return strings.TrimSpace(s)
	}
	for i, o := range p {
		if len(o) == 0 || len(o) > 2 {
			return strings.TrimSpace(s)
		}
		if _, err := strconv.ParseUint(o, 16, 8); err != nil {
			return strings.TrimSpace(s)
		}
		if len(o) == 1 {
			p[i] = "0" + o
		}
	}
	return strings.Join(p, ":")
}

func showID(s string) string {
	if s == "" || s == redacted {
		return "redacted (needs Location)"
	}
	return s
}

// wifiRows: one compact row by default, one row per field with -v.
func wifiRows(w wifiInfo, v int, cmd string) []Result {
	base := Result{Section: "wifi", Kind: "wifi", Name: "wifi " + w.Iface, Cmd: cmd}
	if !w.Associated {
		base.Status, base.Detail = Warn, "not associated"
		return []Result{base}
	}
	st, weak := OK, ""
	if w.RSSI != 0 && w.RSSI <= -75 {
		st, weak = Warn, "weak signal"
	}
	chn := ""
	if w.Channel != "" {
		chn = w.Channel
		if extra := strings.Trim(strings.Join([]string{w.Band, w.Width}, ", "), ", "); extra != "" {
			chn += " (" + extra + ")"
		}
	}
	sig := ""
	if w.RSSI != 0 {
		sig = fmt.Sprintf("%d dBm", w.RSSI)
		if w.Noise != 0 {
			sig += fmt.Sprintf("  noise %d dBm  SNR %d", w.Noise, w.RSSI-w.Noise)
		}
	}
	rate := w.Rate
	if w.MCS != "" && rate != "" {
		rate += "  MCS " + w.MCS
	}
	if v < 1 {
		var parts []string
		switch {
		case (w.SSID == "" || w.SSID == redacted) && (w.BSSID == "" || w.BSSID == redacted):
			parts = append(parts, "SSID/BSSID redacted (needs Location)")
		default:
			parts = append(parts, showID(w.SSID), showID(w.BSSID))
		}
		if chn != "" {
			parts = append(parts, "ch "+chn)
		}
		short := ""
		if w.RSSI != 0 {
			short = fmt.Sprintf("%d dBm", w.RSSI)
			if w.Noise != 0 {
				short += fmt.Sprintf(" (SNR %d)", w.RSSI-w.Noise)
			}
		}
		for _, s := range []string{w.PHY, short, w.Rate, w.Security, w.Country, weak} {
			if s != "" {
				parts = append(parts, s)
			}
		}
		base.Status, base.Detail = st, strings.Join(parts, " · ")
		return []Result{base}
	}
	var out []Result
	for _, f := range [][2]string{{"ssid", showID(w.SSID)}, {"bssid", showID(w.BSSID)}, {"channel", chn},
		{"phy", w.PHY}, {"signal", strings.TrimSpace(sig + "  " + weak)}, {"rate", rate},
		{"security", w.Security}, {"country", w.Country}} {
		if f[1] == "" {
			continue
		}
		x := base
		x.Class, x.Name, x.Detail, x.Status = f[0], w.Iface+" "+f[0], f[1], Info
		if f[0] == "signal" {
			x.Status = st
		}
		out = append(out, x)
	}
	return out
}
