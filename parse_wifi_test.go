package main

import (
	"os"
	"strings"
	"testing"
)

func fixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// Real macOS 15 capture without Location Services: SSID and BSSID redacted.
func TestParseGetsummaryRedacted(t *testing.T) {
	w, ok := parseGetsummary(fixture(t, "getsummary_en0.txt"))
	if !ok {
		t.Fatal("not recognised as Wi-Fi")
	}
	if w.SSID != redacted || w.BSSID != redacted {
		t.Errorf("ssid %q bssid %q, want redacted", w.SSID, w.BSSID)
	}
	if w.Security != "WPA2-PSK" || !w.Associated {
		t.Errorf("%+v", w)
	}
}

func TestParseGetsummaryLocated(t *testing.T) {
	w, _ := parseGetsummary(fixture(t, "getsummary_en0_located.txt"))
	if w.SSID != "TestNet" || w.BSSID != "02:00:00:00:00:01" {
		t.Errorf("ssid %q bssid %q", w.SSID, w.BSSID)
	}
}

func TestParseGetsummaryNotWifi(t *testing.T) {
	if _, ok := parseGetsummary("<dictionary> {\n  InterfaceType : Ethernet\n  LinkStatusActive : TRUE\n}\n"); ok {
		t.Fatal("Ethernet taken for Wi-Fi")
	}
	if _, ok := parseGetsummary(""); ok {
		t.Fatal("empty output taken for Wi-Fi")
	}
}

func TestParseSPAirport(t *testing.T) {
	w, ok := parseSPAirport(fixture(t, "system_profiler_airport.json"), "en0")
	if !ok {
		t.Fatal("no en0")
	}
	want := wifiInfo{Iface: "en0", SSID: redacted, Channel: "11", Band: "2.4GHz", Width: "20MHz",
		PHY: "802.11n", RSSI: -53, Noise: -87, Rate: "144 Mbps", MCS: "15",
		Security: "WPA2 Personal", Country: "US", Associated: true}
	if w != want {
		t.Errorf("\n got %+v\nwant %+v", w, want)
	}
	w, _ = parseSPAirport(fixture(t, "system_profiler_airport_located.json"), "en0")
	if w.SSID != "TestNet" {
		t.Errorf("located ssid %q", w.SSID)
	}
	if _, ok := parseSPAirport(fixture(t, "system_profiler_airport.json"), "en7"); ok {
		t.Error("en7 found")
	}
	if _, ok := parseSPAirport("not json", "en0"); ok {
		t.Error("garbage parsed")
	}
}

func TestSecurityName(t *testing.T) {
	for in, want := range map[string]string{
		"spairport_security_mode_wpa2_personal":       "WPA2 Personal",
		"pairport_security_mode_wpa3_transition":      "WPA3 Transition", // sic, macOS 15
		"spairport_security_mode_wpa2_personal_mixed": "WPA2 Personal Mixed",
		"spairport_security_mode_none":                "None",
	} {
		if got := securityName(in); got != want {
			t.Errorf("%s: %q want %q", in, got, want)
		}
	}
}

func TestMergeWifiPrefersFirstButNotRedacted(t *testing.T) {
	gs, _ := parseGetsummary(fixture(t, "getsummary_en0.txt"))
	sp, _ := parseSPAirport(fixture(t, "system_profiler_airport_located.json"), "en0")
	w := mergeWifi(gs, sp)
	if w.SSID != "TestNet" { // getsummary redacted, system_profiler had it
		t.Errorf("ssid %q", w.SSID)
	}
	if w.Security != "WPA2-PSK" || w.Channel != "11" || w.RSSI != -53 {
		t.Errorf("merge %+v", w)
	}
	if w.BSSID != redacted {
		t.Errorf("bssid %q", w.BSSID)
	}
}

func TestParseIw(t *testing.T) {
	ifs := parseIwDev(fixture(t, "iw_dev_linux.txt"))
	if len(ifs) != 1 || ifs[0].Iface != "wlan0" || ifs[0].Channel != "36" || ifs[0].Width != "80MHz" || ifs[0].SSID != "TestNet" {
		t.Fatalf("iw dev %+v", ifs)
	}
	w := parseIwLink(fixture(t, "iw_link_linux.txt"))
	if w.BSSID != "02:00:00:00:00:01" || w.SSID != "TestNet" || w.RSSI != -58 ||
		w.Rate != "390 Mbps" || w.Band != "5GHz" || w.Channel != "36" || !w.Associated {
		t.Fatalf("iw link %+v", w)
	}
	if w := parseIwLink("Not connected.\n"); w.Associated {
		t.Fatal("not connected parsed as associated")
	}
}

func TestFreqChannel(t *testing.T) {
	for f, want := range map[int][2]string{2412: {"1", "2.4GHz"}, 2462: {"11", "2.4GHz"}, 2484: {"14", "2.4GHz"},
		5180: {"36", "5GHz"}, 5825: {"165", "5GHz"}, 5955: {"1", "6GHz"}, 6115: {"33", "6GHz"}} {
		ch, band := freqChannel(f)
		if ch != want[0] || band != want[1] {
			t.Errorf("%d: %s %s want %v", f, ch, band, want)
		}
	}
}

func TestWifiRowsCompact(t *testing.T) {
	gs, _ := parseGetsummary(fixture(t, "getsummary_en0.txt"))
	sp, _ := parseSPAirport(fixture(t, "system_profiler_airport.json"), "en0")
	rs := wifiRows(mergeWifi(gs, sp), 0, "system_profiler SPAirPortDataType")
	if len(rs) != 1 {
		t.Fatalf("%d rows", len(rs))
	}
	x := rs[0]
	if x.Section != "wifi" || x.Status != OK || x.Cmd == "" {
		t.Errorf("%+v", x)
	}
	for _, s := range []string{"redacted (needs Location)", "ch 11", "2.4GHz", "20MHz", "802.11n", "-53 dBm", "SNR 34", "144 Mbps", "WPA2-PSK"} {
		if !strings.Contains(x.Detail, s) {
			t.Errorf("detail %q lacks %q", x.Detail, s)
		}
	}
}

func TestWifiRowsVerbose(t *testing.T) {
	sp, _ := parseSPAirport(fixture(t, "system_profiler_airport_located.json"), "en0")
	rs := wifiRows(sp, 1, "system_profiler SPAirPortDataType")
	got := map[string]string{}
	for _, x := range rs {
		got[x.Class] = x.Detail
		if x.Cmd == "" {
			t.Errorf("%s: no Cmd", x.Name)
		}
	}
	for k, v := range map[string]string{"ssid": "TestNet", "bssid": "redacted (needs Location)", "channel": "11 (2.4GHz, 20MHz)",
		"phy": "802.11n", "signal": "-53 dBm  noise -87 dBm  SNR 34", "rate": "144 Mbps  MCS 15", "security": "WPA2 Personal", "country": "US"} {
		if got[k] != v {
			t.Errorf("%s: %q want %q", k, got[k], v)
		}
	}
}

func TestWifiRowsStatus(t *testing.T) {
	weak := wifiInfo{Iface: "en0", SSID: "TestNet", RSSI: -80, Noise: -90, Associated: true}
	if rs := wifiRows(weak, 0, "x"); rs[0].Status != Warn || !strings.Contains(rs[0].Detail, "weak") {
		t.Errorf("weak: %+v", rs[0])
	}
	off := wifiInfo{Iface: "en0"}
	if rs := wifiRows(off, 1, "x"); len(rs) != 1 || rs[0].Status != Warn || !strings.Contains(rs[0].Detail, "not associated") {
		t.Errorf("unassociated: %+v", rs)
	}
}
