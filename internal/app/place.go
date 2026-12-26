package app

// place: which known network is this? (docs/specs/cli.md § place)
// Every logged run learns its network (tables nets, net_devs); a place is a
// name on one or more of them. Matching is local and explainable: the same
// gateway MAC, else two or more known devices. Nothing is sent.

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/signal"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/mcint/netcheck/internal/oui"
	"github.com/mcint/netcheck/internal/store"
)

// ---------------------------------------------------------------- fingerprint

// netFP is what identifies a network without asking anyone.
type netFP struct {
	MAC, GW, LAN, DHCP, Domain string
	Devs                       []string // globally unique MACs seen on the LAN, sorted
	Metered                    bool     // macOS's own hotspot mark
}

// fingerprint reads the physical network out of NetInfo. Behind a tunnel
// default route (VPN, exit node) that is the DHCP interface and its router.
func fingerprint(ni *NetInfo, table []neigh) netFP {
	var fp netFP
	if ni == nil {
		return fp
	}
	fp.Metered = ni.Metered
	ifc, gwMAC := ni.GW4If, ni.GWMAC
	fp.GW = ni.GW4
	if ifc == "" || isTunnel(ifc) {
		ifc, fp.GW, gwMAC = "", "", ""
		switch {
		case ni.DHCP != nil:
			ifc = ni.DHCP.Iface
			fp.GW = strings.Trim(strings.Split(ni.DHCP.Router, ",")[0], " {}")
		case ni.GW6 != "" && !isTunnel(ni.GW6If):
			ifc = ni.GW6If
			fp.GW, _, _ = strings.Cut(ni.GW6, "%")
		}
	}
	if d := ni.DHCP; d != nil && d.Iface == ifc {
		fp.DHCP, fp.Domain = d.Server, strings.TrimSuffix(d.Domain, ".")
	}
	gw, _ := netip.ParseAddr(fp.GW)
	var lan netip.Prefix
	own := ""
	for _, i := range ni.Ifaces {
		if i.Name != ifc {
			continue
		}
		own = i.MAC.String()
		for _, a := range i.Addrs {
			p, err := netip.ParsePrefix(a)
			if err != nil || !p.Addr().Is4() {
				continue
			}
			if !lan.IsValid() || p.Contains(gw) {
				lan = p.Masked()
			}
		}
	}
	if lan.IsValid() {
		fp.LAN = lan.String()
	}
	if gwMAC != "" {
		fp.MAC = oui.NormMAC(gwMAC)
	}
	seen := map[string]bool{}
	for _, n := range table {
		if n.MAC == "" || n.Iface != ifc {
			continue
		}
		if n.IP == fp.GW {
			if fp.MAC == "" {
				fp.MAC = n.MAC
			}
			continue
		}
		ip, err := netip.ParseAddr(n.IP)
		if err != nil || !lan.IsValid() || !lan.Contains(ip) || n.Permanent || n.MAC == own ||
			oui.MACLocal(n.MAC) || oui.MACMulticast(n.MAC) || seen[n.MAC] {
			continue
		}
		seen[n.MAC] = true
		fp.Devs = append(fp.Devs, n.MAC)
	}
	fp.Devs = slices.DeleteFunc(fp.Devs, func(m string) bool { return m == fp.MAC })
	sort.Strings(fp.Devs)
	if len(fp.Devs) == 0 {
		fp.Devs = nil
	}
	return fp
}

// virtualRouterMACs: VRRP v4/v6 and HSRP prefixes. Many sites use the same ones.
var virtualRouterMACs = []string{"00:00:5e:00:01:", "00:00:5e:00:02:", "00:00:0c:07:ac:", "00:00:0c:9f:f", "00:05:73:a0:0"}

// id is the strongest identifier available; also the key networks are learned under.
func (f netFP) id() string {
	join := func(kind string, parts ...string) string {
		return kind + strings.Join(slices.DeleteFunc(parts, func(s string) bool { return s == "" }), ",")
	}
	switch {
	case f.MAC != "" && slices.ContainsFunc(virtualRouterMACs, func(p string) bool { return strings.HasPrefix(f.MAC, p) }):
		return join("shared:", f.MAC, f.LAN, f.Domain)
	case f.MAC != "":
		return "mac:" + f.MAC
	case f.LAN != "":
		return join("lan:", f.LAN, f.GW, f.Domain)
	}
	return "none"
}

// strongID: good enough to state a name as fact, and to learn from.
func strongID(id string) bool {
	return strings.HasPrefix(id, "mac:") || strings.HasPrefix(id, "shared:")
}

// rawNeighs reads the IPv4 neighbour table a run already captured.
func rawNeighs(l *rawLog) []neigh {
	if l == nil {
		return nil
	}
	for _, c := range l.All() {
		switch c.Cmd {
		case "arp -an":
			return parseArpDarwin(c.Out)
		case "ip neigh":
			return parseIPNeigh(c.Out)
		}
	}
	return nil
}

// placeScan fingerprints the current network from local tables; tests replace it.
var placeScan = func() netFP {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	tbl := make(chan []neigh, 1)
	go func() { tbl <- neighTable(ctx) }()
	ni := gatherNet(ctx, false)
	return fingerprint(ni, <-tbl)
}

// ---------------------------------------------------------------- learned networks

// knownNet is one learned network; Place is "" until named.
type knownNet struct {
	netFP
	Key, Place  string
	First, Last time.Time
	Runs        int64
	Fix         *locFix   // saved with --where
	Tags        []tagNote // newest first
	Fixes       []fixNote // every location attempt here, newest first
	Moves       *bool     // --moves / --stays; nil means work it out
}

// locFix is one answer from the netcheck-where helper.
type locFix struct {
	Lat  float64 `json:"lat"`
	Lon  float64 `json:"lon"`
	Acc  float64 `json:"acc"`
	SSID string  `json:"ssid"`
	Err  string  `json:"error"`
}

func (f locFix) String() string {
	s := fmt.Sprintf("%.5f,%.5f ±%.0fm", f.Lat, f.Lon, f.Acc)
	if f.SSID != "" {
		s += "  " + f.SSID
	}
	return s
}

// learnStmts upserts a network and its devices; n is the number of runs to
// count (0 when only naming). Empty fields never erase what was learned.
func learnStmts(fp netFP, ts time.Time, n int) []store.Stmt {
	key, at, metered := clean(fp.id()), ts.Format(time.RFC3339Nano), 0
	if fp.Metered {
		metered = 1
	}
	st := []store.Stmt{{SQL: `INSERT INTO nets(key, mac, gw, lan, dhcp, domain, place, first, last, runs, metered)
		VALUES(?, ?, ?, ?, ?, ?, '', ?, ?, ?, ?)
		ON CONFLICT(key) DO UPDATE SET runs = runs + excluded.runs,
			metered = max(coalesce(metered, 0), excluded.metered),
			first = min(first, excluded.first), last = max(last, excluded.last),
			gw = CASE excluded.gw WHEN '' THEN gw ELSE excluded.gw END,
			lan = CASE excluded.lan WHEN '' THEN lan ELSE excluded.lan END,
			dhcp = CASE excluded.dhcp WHEN '' THEN dhcp ELSE excluded.dhcp END,
			domain = CASE excluded.domain WHEN '' THEN domain ELSE excluded.domain END`,
		Args: []any{key, clean(fp.MAC), clean(fp.GW), clean(fp.LAN), clean(fp.DHCP), clean(fp.Domain), at, at, n, metered}}}
	for _, d := range fp.Devs {
		st = append(st, store.Stmt{SQL: `INSERT INTO net_devs(key, mac, n, last) VALUES(?, ?, 1, ?)
			ON CONFLICT(key, mac) DO UPDATE SET n = n + 1, last = excluded.last`, Args: []any{key, d, at}})
	}
	return st
}

// learnOldRuns gives pre-place runs their network, so old visits can be named.
func learnOldRuns(s store.Store) error {
	rows, err := s.Query(`SELECT netid, coalesce(dhcp_domain, '') AS domain, min(ts) AS first, max(ts) AS last, count(*) AS n
		FROM runs WHERE coalesce(net, '') = '' GROUP BY netid, domain ORDER BY last`)
	if err != nil {
		return err
	}
	var st []store.Stmt
	for _, r := range rows {
		fp := netFP{MAC: macOf(store.Str(r["netid"])), Domain: store.Str(r["domain"])}
		if !strongID(fp.id()) {
			continue
		}
		if more := oldRunFP(s, store.Str(r["netid"])); more.id() == fp.id() {
			more.Domain = fp.Domain
			fp = more
		}
		last, err := time.Parse(time.RFC3339Nano, store.Str(r["last"]))
		if err != nil {
			continue
		}
		st = append(st, learnStmts(fp, last, int(store.Int(r["n"])))...)
		st = append(st,
			store.Stmt{SQL: "UPDATE nets SET first = min(first, ?) WHERE key = ?", Args: []any{store.Str(r["first"]), fp.id()}},
			store.Stmt{SQL: "UPDATE runs SET net = ? WHERE netid = ? AND coalesce(dhcp_domain, '') = ?", Args: []any{fp.id(), store.Str(r["netid"]), fp.Domain}})
	}
	if len(st) == 0 {
		return nil
	}
	return s.Exec(st...)
}

// oldRunFP rebuilds a fingerprint from the newest run on netid that kept its
// raw neighbour table. Best effort: the zero value when there is none.
func oldRunFP(s store.Store, netid string) netFP {
	raw := map[string]string{}
	rows, _ := s.Query(`SELECT r.cmd AS cmd, b.out AS out FROM run_raw r JOIN raw b ON b.sha = r.sha WHERE r.run_id =
		(SELECT max(x.run_id) FROM run_raw x JOIN runs ON runs.id = x.run_id WHERE runs.netid = ? AND x.cmd = 'arp -an')`, netid)
	for _, r := range rows {
		raw[store.Str(r["cmd"])] = store.Str(r["out"])
	}
	if raw["arp -an"] == "" {
		return netFP{}
	}
	ni := &NetInfo{GWMAC: netid}
	ni.GW4, ni.GW4If = parseRouteGet(raw["route -n get default"])
	for _, ifc := range []string{"en0", "en1", ni.GW4If} {
		if d := parseGetpacket(raw["ipconfig getpacket "+ifc], false); d != nil {
			d.Iface = ifc
			ni.DHCP = d
			break
		}
	}
	rows, _ = s.Query(`SELECT name, detail FROM rows WHERE section = 'net' AND kind = 'iface' AND run_id =
		(SELECT max(x.run_id) FROM rows x JOIN runs ON runs.id = x.run_id WHERE runs.netid = ? AND x.section = 'net' AND x.kind = 'iface')`, netid)
	for _, r := range rows {
		ni.Ifaces = append(ni.Ifaces, Iface{Name: store.Str(r["name"]), Addrs: strings.Fields(store.Str(r["detail"]))})
	}
	return fingerprint(ni, parseArpDarwin(raw["arp -an"]))
}

// macOf: a run's netid as a MAC, or "" when it is only an address.
func macOf(netid string) string {
	if m := oui.NormMAC(netid); len(m) == 17 && strings.Count(m, ":") == 5 {
		return m
	}
	return ""
}

func loadNets(s store.Store) ([]knownNet, error) {
	rows, err := s.Query("SELECT key, mac, gw, lan, dhcp, domain, place, first, last, runs, lat, lon, acc, ssid, metered, moves FROM nets ORDER BY last DESC, key")
	if err != nil {
		return nil, err
	}
	devs, err := s.Query("SELECT key, mac FROM net_devs ORDER BY key, mac")
	if err != nil {
		return nil, err
	}
	tags, err := loadTags(s)
	if err != nil {
		return nil, err
	}
	fixes, err := loadFixes(s)
	if err != nil {
		return nil, err
	}
	by := map[string][]string{}
	for _, d := range devs {
		by[store.Str(d["key"])] = append(by[store.Str(d["key"])], store.Str(d["mac"]))
	}
	out := make([]knownNet, 0, len(rows))
	for _, r := range rows {
		k := knownNet{Key: store.Str(r["key"]), Place: store.Str(r["place"]), Runs: store.Int(r["runs"])}
		k.netFP = netFP{MAC: store.Str(r["mac"]), GW: store.Str(r["gw"]), LAN: store.Str(r["lan"]),
			DHCP: store.Str(r["dhcp"]), Domain: store.Str(r["domain"]), Devs: by[k.Key]}
		if r["lat"] != nil {
			k.Fix = &locFix{Lat: store.Float(r["lat"]), Lon: store.Float(r["lon"]), Acc: store.Float(r["acc"]), SSID: store.Str(r["ssid"])}
		}
		k.Tags, k.Fixes, k.Metered = tags[k.Key], fixes[k.Key], store.Int(r["metered"]) == 1
		if r["moves"] != nil {
			m := store.Int(r["moves"]) == 1
			k.Moves = &m
		}
		k.First, _ = time.Parse(time.RFC3339Nano, store.Str(r["first"]))
		k.Last, _ = time.Parse(time.RFC3339Nano, store.Str(r["last"]))
		out = append(out, k)
	}
	return out, nil
}

// ---------------------------------------------------------------- matching

type placeMatch struct {
	Name     string
	Inferred bool   // not by a strong ID: printed with ~
	Why      string // the evidence, in words
	Net      *knownNet
	Tags     []string // fresh one-off tags on this network, newest first, without "+"
}

// label is what the simple form prints before the ID: "home", "~home",
// "home +party", "+cafe" or "".
func (m placeMatch) label() string {
	var ws []string
	if m.Name != "" && m.Inferred {
		ws = append(ws, "~"+m.Name)
	} else if m.Name != "" {
		ws = append(ws, m.Name)
	}
	for _, t := range m.Tags {
		ws = append(ws, "+"+t)
	}
	return strings.Join(ws, " ")
}

// ---------------------------------------------------------------- tags

// tagFresh: how long a one-off tag keeps describing the network it was put on.
const tagFresh = 12 * time.Hour

type tagNote struct {
	Tag string
	At  time.Time
}

func loadTags(s store.Store) (map[string][]tagNote, error) {
	rows, err := s.Query("SELECT net, tag, ts FROM tags ORDER BY rowid DESC")
	if err != nil {
		return nil, err
	}
	out := map[string][]tagNote{}
	for _, r := range rows {
		at, _ := time.Parse(time.RFC3339Nano, store.Str(r["ts"]))
		out[store.Str(r["net"])] = append(out[store.Str(r["net"])], tagNote{store.Str(r["tag"]), at})
	}
	return out, nil
}

// freshTags: distinct tags put on the network within tagFresh, newest first.
func freshTags(ts []tagNote, now time.Time) (out []string) {
	for _, t := range ts {
		if now.Sub(t.At) < tagFresh && !slices.Contains(out, t.Tag) {
			out = append(out, t.Tag)
		}
	}
	return out
}

// parseTags checks +NAME words and returns the names.
func parseTags(words []string) ([]string, error) {
	var out []string
	for _, w := range words {
		name := strings.TrimPrefix(w, "+")
		if err := validPlace(name); err != nil {
			return nil, fmt.Errorf("tag %s: %w", w, err)
		}
		out = append(out, name)
	}
	return out, nil
}

// addTags notes tags on a network; run 0 means none. The network is learned
// too, so a weak ID still shows up in place list.
func addTags(s store.Store, fp netFP, run int64, at time.Time, tags []string) error {
	var st []store.Stmt
	if fp.id() != "none" {
		st = learnStmts(netFP{Metered: fp.Metered, MAC: fp.MAC, GW: fp.GW, LAN: fp.LAN, DHCP: fp.DHCP, Domain: fp.Domain}, at, 0)
	}
	var ref any
	if run > 0 {
		ref = run
	}
	for _, t := range tags {
		st = append(st, store.Stmt{SQL: "INSERT INTO tags(ts, net, run_id, tag) VALUES(?, ?, ?, ?)",
			Args: []any{at.Format(time.RFC3339Nano), fp.id(), ref, t}})
	}
	return s.Exec(st...)
}

// tagRun: `netcheck +cafe`. Never changes the verdict or exit code.
func tagRun(o *Opts, ni *NetInfo, logged bool) []string {
	fp := fingerprint(ni, rawNeighs(o.Raw))
	if ni == nil {
		fp = placeScan()
	}
	if fp.id() == "none" && !logged {
		return []string{"no network to tag"}
	}
	s, err := openHistory(dbPath())
	if err != nil {
		return []string{err.Error()}
	}
	defer s.Close()
	run := int64(0)
	if logged {
		run, _ = resolveRun(s, "-1")
	}
	if err := addTags(s, fp, run, time.Now(), o.Tags); err != nil {
		return []string{err.Error()}
	}
	return nil // the footer shows them
}

const minSharedDevs = 2

func shared(a, b []string) (n int) {
	for _, x := range a {
		if slices.Contains(b, x) {
			n++
		}
	}
	return n
}

// byDevices: the one place whose networks share the most devices with fp.
func byDevices(nets []knownNet, fp netFP) (name string, n int) {
	best := map[string]int{}
	for _, k := range nets {
		if k.Place != "" && k.Key != fp.id() {
			best[k.Place] = max(best[k.Place], shared(fp.Devs, k.Devs))
		}
	}
	tie := false
	for p, c := range best {
		switch {
		case c > n:
			name, n, tie = p, c, false
		case c == n:
			tie = true
		}
	}
	if n < minSharedDevs || tie {
		return "", 0
	}
	return name, n
}

// lookalike: a named network with the same LAN range, gateway and domain.
// Common defaults collide, so this is only ever a remark.
func lookalike(nets []knownNet, fp netFP, not string) string {
	for _, k := range nets {
		if k.Place != "" && !strings.EqualFold(k.Place, not) && k.Key != fp.id() && fp.LAN != "" &&
			k.LAN == fp.LAN && k.GW == fp.GW && k.Domain == fp.Domain {
			return k.Place
		}
	}
	return ""
}

func matchPlace(nets []knownNet, fp netFP) placeMatch {
	id := fp.id()
	var m placeMatch
	if id == "none" {
		return m
	}
	for i := range nets {
		if nets[i].Key == id {
			m.Net = &nets[i]
			m.Tags = freshTags(nets[i].Tags, time.Now())
		}
	}
	if m.Net != nil && m.Net.Place != "" {
		m.Name, m.Inferred, m.Why = m.Net.Place, !strongID(id), "same gateway MAC"
		if m.Inferred {
			m.Why = "same LAN range and gateway only (weak)"
		}
		return m
	}
	if name, n := byDevices(nets, fp); name != "" {
		m.Name, m.Inferred, m.Why = name, true, fmt.Sprintf("new gateway, but %d devices known from %s", n, name)
		return m
	}
	m.Why = "not named yet"
	if p := lookalike(nets, fp, ""); p != "" {
		m.Why += "; same LAN range, gateway and domain as " + p + " (common defaults, so not proof)"
	}
	return m
}

// ---------------------------------------------------------------- naming

var placeNameRe = regexp.MustCompile(`^[\p{L}\p{N}][\p{L}\p{N}._-]*$`)

func validPlace(name string) error {
	if !placeNameRe.MatchString(name) || len([]rune(name)) > 40 {
		return fmt.Errorf("%q is not a place name: one word, up to 40 letters, digits, '.', '_' or '-'", name)
	}
	return nil
}

// errConflict: refused because the evidence disagrees; the message names the override.
var errConflict = errors.New("conflict")

func (k knownNet) String() string {
	s := k.Key
	if k.LAN != "" && !strings.Contains(k.Key, k.LAN) {
		s += "  " + k.LAN
	}
	if k.Domain != "" && !strings.HasSuffix(k.Key, ","+k.Domain) {
		s += "  " + k.Domain
	}
	return s
}

// savePlace names fp's network and returns remarks. Two overrides, two
// meanings: add = a further network of that place, force = the existing name
// or the devices are wrong about this one.
func savePlace(s store.Store, fp netFP, name string, add, force bool) ([]string, error) {
	nets, err := loadNets(s)
	if err != nil {
		return nil, err
	}
	id := fp.id()
	var cur *knownNet
	var others []knownNet
	for i, k := range nets {
		if k.Key == id {
			cur = &nets[i]
		} else if strings.EqualFold(k.Place, name) {
			others = append(others, k)
		}
	}
	var notes []string
	if cur != nil {
		for _, f := range [][3]string{{"LAN", cur.LAN, fp.LAN}, {"gateway", cur.GW, fp.GW}, {"domain", cur.Domain, fp.Domain}} {
			if f[1] != "" && f[2] != "" && f[1] != f[2] {
				notes = append(notes, fmt.Sprintf("%s changed since last seen: %s → %s", f[0], f[1], f[2]))
			}
		}
	}
	if cur != nil && strings.EqualFold(cur.Place, name) {
		notes = append([]string{fmt.Sprintf("already %s  %s", cur.Place, id)}, notes...)
		return notes, s.Exec(learnStmts(fp, time.Now(), 0)...)
	}
	if !force {
		if cur != nil && cur.Place != "" {
			return nil, fmt.Errorf("%w: this network is already %s (%s)\n  rename the place: netcheck place rename %s %s\n  relabel only this network: --force",
				errConflict, cur.Place, cur, cur.Place, name)
		}
		if p, n := byDevices(nets, fp); p != "" && !strings.EqualFold(p, name) {
			return nil, fmt.Errorf("%w: %d devices here are known from %s\n  same place, new router: netcheck place save %s --add\n  really a different place: --force",
				errConflict, n, p, p)
		}
	}
	if len(others) > 0 && !add {
		msg := fmt.Sprintf("%s is in use for another network:", others[0].Place)
		for _, k := range others {
			msg += fmt.Sprintf("\n    %s  last %s", k, k.Last.Local().Format("2006-01-02"))
			if n := shared(fp.Devs, k.Devs); n > 0 {
				msg += fmt.Sprintf("  (%d shared devices)", n)
			}
		}
		return nil, fmt.Errorf("%w: %s\n  this is %s\n  a second network of the same place: --add, otherwise pick another name",
			errConflict, msg, knownNet{netFP: fp, Key: id})
	}
	if len(others) > 0 {
		name = others[0].Place // keep the spelling in use
	}
	if yes, why := travels(fp, cur); yes {
		notes = append(notes, "this is a hotspot ("+why+"), so the name travels with it; for a one-off: netcheck place +"+name+"; if it stays put: --stays")
	}
	if !strongID(id) {
		notes = append(notes, "weak ID (gateway MAC unknown): matches will show as ~"+name)
	}
	if p := lookalike(nets, fp, name); p != "" {
		notes = append(notes, "same LAN range, gateway and domain as "+p+", but a different router")
	}
	st := append(learnStmts(fp, time.Now(), 0), store.Stmt{SQL: "UPDATE nets SET place = ? WHERE key = ?", Args: []any{name, id}})
	return append([]string{fmt.Sprintf("saved %s  %s", name, id)}, notes...), s.Exec(st...)
}

// runNet: the network a logged run was on, as learned.
func runNet(s store.Store, ref string) (netFP, error) {
	run, err := resolveRun(s, ref)
	if err != nil {
		return netFP{}, err
	}
	rows, err := s.Query("SELECT net FROM runs WHERE id = ?", run)
	if err != nil {
		return netFP{}, err
	}
	nets, err := loadNets(s)
	if err != nil {
		return netFP{}, err
	}
	for _, k := range nets {
		if k.Key == store.Str(rows[0]["net"]) {
			return k.netFP, nil
		}
	}
	return netFP{}, fmt.Errorf("run %d has no identifiable network (gateway MAC unknown)", run)
}

// placeNames: learned key → place, for history.
func placeNames(s store.Store) map[string]string {
	out := map[string]string{}
	rows, _ := s.Query("SELECT key, place FROM nets WHERE place <> ''")
	for _, r := range rows {
		out[store.Str(r["key"])] = store.Str(r["place"])
	}
	return out
}

// placeOfRun: the footer's place, from what the run gathered. Quiet on any
// failure: a place is never worth a failed check.
func placeOfRun(o *Opts, ni *NetInfo) string {
	if ni == nil {
		return ""
	}
	if _, err := os.Stat(dbPath()); err != nil {
		return ""
	}
	s, err := openHistory(dbPath())
	if err != nil {
		return ""
	}
	defer s.Close()
	nets, err := loadNets(s)
	if err != nil {
		return ""
	}
	return matchPlace(nets, fingerprint(ni, rawNeighs(o.Raw))).label()
}

// nameRun: --place=NAME. The run's own tables are used, plus the neighbour
// table when the arp phase didn't read it. A refusal is reported, and never
// changes the verdict or exit code.
func nameRun(o *Opts, ni *NetInfo) (place string, notes []string) {
	fp := fingerprint(ni, rawNeighs(o.Raw))
	if ni == nil || fp.Devs == nil {
		fp = placeScan()
	}
	if fp.id() == "none" {
		return "", []string{"no network to name"}
	}
	s, err := openHistory(dbPath())
	if err != nil {
		return "", []string{err.Error()}
	}
	defer s.Close()
	notes, err = savePlace(s, fp, o.Place, false, false)
	if err != nil {
		notes = []string{err.Error() + "\n  (without rescanning: netcheck place save " + o.Place + " --last --add or --force)"}
	}
	if nets, err := loadNets(s); err == nil {
		place = matchPlace(nets, fp).label()
	}
	return place, notes
}

// ---------------------------------------------------------------- command

const placeUsage = `usage: netcheck place [-v | --json]            one line: NAME ID, or just the ID if unnamed
       netcheck place save NAME [--last | --run REF] [--add] [--force] [--moves | --stays]
       netcheck place [save NAME | +NAME] --where   also ask the Location helper (helper/where/build.sh)
       netcheck place +NAME [--last | --run REF]   one-off tag: where you are this time
       netcheck place list | rename OLD NEW | forget NAME | forget +NAME
       netcheck --place=NAME                   run the checks, then name the network
exit: 0 named · 1 unnamed or refused · 2 no network · 3 usage
`

func runPlace(args []string) int { return placeCmd(os.Stdout, args) }

func placeCmd(w io.Writer, args []string) int {
	fs := flag.NewFlagSet("place", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	verbose := fs.Bool("v", false, "")
	asJSON := fs.Bool("json", false, "")
	last := fs.Bool("last", false, "")
	run := fs.String("run", "", "")
	add := fs.Bool("add", false, "")
	force := fs.Bool("force", false, "")
	where := fs.Bool("where", false, "")
	moves := fs.Bool("moves", false, "")
	stays := fs.Bool("stays", false, "")
	usageErr := func(msg string) int {
		fmt.Fprintf(w, "netcheck place: %s\n%s", msg, placeUsage)
		return 3
	}
	var pos []string
	for { // flags and words in any order; after "--" everything is a word
		n := len(args)
		if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(w, placeUsage)
			return 0
		} else if err != nil {
			return usageErr(err.Error())
		}
		rest := fs.Args()
		if used := n - len(rest); used > 0 && args[used-1] == "--" {
			pos = append(pos, rest...)
			break
		}
		if len(rest) == 0 {
			break
		}
		pos, args = append(pos, rest[0]), rest[1:]
	}
	sub, tagging := "", len(pos) > 0 && strings.HasPrefix(pos[0], "+")
	var tags []string
	if tagging {
		var err error
		for _, w := range pos {
			if !strings.HasPrefix(w, "+") {
				return usageErr("tags stand alone: netcheck place +NAME …")
			}
		}
		if tags, err = parseTags(pos); err != nil {
			return usageErr(err.Error())
		}
		sub, pos = "tag", nil
	} else if len(pos) > 0 {
		sub, pos = pos[0], pos[1:]
		if sub == "tag" {
			sub = "tag " // not a word: tags are written +NAME
		}
	}
	saveFlags := (*last || *run != "") && sub != "tag" || *add || *force || *moves || *stays
	if want, ok := map[string]int{"": 0, "tag": 0, "list": 0, "save": 1, "forget": 1, "rename": 2}[sub]; !ok {
		return usageErr(fmt.Sprintf("unknown subcommand %q", sub))
	} else if len(pos) != want || (saveFlags && sub != "save") {
		return usageErr("wrong arguments for place " + sub)
	}
	if *last && *run != "" {
		return usageErr("--last and --run are alternatives")
	}
	if *moves && *stays {
		return usageErr("--moves and --stays are opposites")
	}
	if *last {
		*run = "-1"
	}
	if *where && (*run != "" || (sub != "" && sub != "save" && sub != "tag")) {
		return usageErr("--where is about here and now: use it with place, place save NAME or place +NAME")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt) // Ctrl-C withdraws the prompt
	defer stop()
	// locate takes and records a fix; its outcome never changes the exit code
	locate := func(s store.Store, fp netFP, tags []string) string {
		nets, err := loadNets(s)
		if err != nil {
			return "no location: " + err.Error()
		}
		travel, _ := travels(fp, matchPlace(nets, fp).Net)
		msg, err := takeFix(ctx, s, nets, fp, 0, tags, travel)
		if err != nil {
			return "no location: " + err.Error()
		}
		return msg
	}
	if sub == "save" || sub == "rename" {
		if err := validPlace(pos[len(pos)-1]); err != nil {
			return usageErr(err.Error())
		}
	}

	var s store.Store
	var err error
	if _, serr := os.Stat(dbPath()); serr == nil || sub == "save" || sub == "list" || sub == "tag" || *where {
		if s, err = openHistory(dbPath()); err != nil {
			fmt.Fprintln(os.Stderr, "netcheck: place:", err)
			if sub != "" {
				return 1
			}
			s = nil // the ID needs no database
		} else {
			defer s.Close()
		}
	}
	fail := func(err error) int {
		fmt.Fprintln(w, "netcheck place:", termSafeLines(err.Error()))
		if errors.Is(err, errUsage) {
			return 3
		}
		return 1
	}

	switch sub {
	case "list":
		nets, err := loadNets(s)
		if err != nil {
			return fail(err)
		}
		writePlaces(w, nets, *asJSON)
		return 0
	case "rename", "forget":
		if s == nil {
			return fail(fmt.Errorf("no place named %s", pos[0]))
		}
		if tag, ok := strings.CutPrefix(pos[0], "+"); ok && sub == "forget" {
			kept, err := forgetTag(s, tag)
			if err != nil {
				return fail(err)
			}
			fmt.Fprintf(w, "forgot %s, and where it was\n", pos[0])
			for _, p := range kept {
				fmt.Fprintf(w, "%s still has that location as its own; to drop it: netcheck place forget %s\n", p, p)
			}
			return 0
		}
		to := ""
		if sub == "rename" {
			to = pos[1]
		}
		if err := relabel(s, pos[0], to); err != nil {
			return fail(err)
		}
		if to == "" {
			fmt.Fprintf(w, "forgot %s and its location (its networks stay learned)\n", pos[0])
		} else {
			fmt.Fprintf(w, "renamed %s → %s\n", pos[0], to)
		}
		return 0
	case "tag":
		fp, at, id := netFP{}, time.Now(), int64(0)
		if *run != "" {
			if id, err = resolveRun(s, *run); err != nil {
				return fail(err)
			}
			fp, _ = runNet(s, *run) // a run without an identifiable network can still be tagged
			if rows, err := s.Query("SELECT ts FROM runs WHERE id = ?", id); err == nil && len(rows) == 1 {
				at, _ = time.Parse(time.RFC3339Nano, store.Str(rows[0]["ts"]))
			}
		} else if fp = placeScan(); fp.id() == "none" {
			fmt.Fprintln(w, "netcheck place: no network to tag")
			return 2
		}
		if err := addTags(s, fp, id, at, tags); err != nil {
			return fail(err)
		}
		fmt.Fprintf(w, "tagged +%s  %s\n", strings.Join(tags, " +"), termSafe(fp.id()))
		if *where {
			fmt.Fprintln(w, "where:", termSafe(locate(s, fp, tags)))
		}
		return 0
	case "save":
		var fp netFP
		if *run != "" {
			if fp, err = runNet(s, *run); err != nil {
				return fail(err)
			}
		} else if fp = placeScan(); fp.id() == "none" {
			fmt.Fprintln(w, "netcheck place: no network to name")
			return 2
		}
		notes, err := savePlace(s, fp, pos[0], *add, *force)
		if err != nil {
			return fail(err)
		}
		for _, n := range notes {
			fmt.Fprintln(w, termSafe(n))
		}
		if *moves || *stays {
			n := 0
			if *moves {
				n = 1
			}
			if err := s.Exec(store.Stmt{SQL: "UPDATE nets SET moves = ? WHERE key = ?", Args: []any{n, fp.id()}}); err != nil {
				return fail(err)
			}
		}
		if *where {
			fmt.Fprintln(w, "where:", termSafe(locate(s, fp, nil)))
		}
		return 0
	}

	fp := placeScan()
	var nets []knownNet
	if s != nil {
		if nets, err = loadNets(s); err != nil {
			fmt.Fprintln(os.Stderr, "netcheck: place:", err)
		}
	}
	m := matchPlace(nets, fp)
	writePlace(w, fp, m, *verbose, *asJSON)
	if *where && fp.id() != "none" {
		out := w
		if *asJSON {
			out = os.Stderr
		}
		if s == nil {
			fmt.Fprintln(out, "  where    no location: the history can't be opened")
		} else {
			fmt.Fprintln(out, "  where    "+termSafe(locate(s, fp, nil)))
		}
	}
	switch {
	case m.Name != "":
		return 0
	case fp.id() == "none":
		return 2
	}
	return 1
}

// termSafeLines keeps our own line breaks and escapes everything else.
func termSafeLines(s string) string {
	ls := strings.Split(s, "\n")
	for i := range ls {
		ls[i] = termSafe(ls[i])
	}
	return strings.Join(ls, "\n")
}

// wipeFix drops an attempt's location but keeps its time, so forgetting a spot
// does not make the next check ask for it again at once.
const wipeFix = "UPDATE fixes SET lat = NULL, lon = NULL, acc = NULL, ssid = '', err = 'forgotten'"

// forgetTag removes a tag and the locations only it was given to. A location
// that also has other tags keeps those. The copy saved with an unnamed network
// goes too; a named one keeps its own, and those names are returned.
func forgetTag(s store.Store, tag string) (kept []string, err error) {
	tags, err := s.Query("SELECT count(*) AS n FROM tags WHERE tag = ? COLLATE NOCASE", tag)
	if err != nil {
		return nil, err
	}
	const isCopy = "fixes.net = nets.key AND fixes.lat = nets.lat AND fixes.lon = nets.lon"
	fixes, err := s.Query(`SELECT fixes.rowid AS id, fixes.tag AS tag, nets.place AS place
		FROM fixes LEFT JOIN nets ON ` + isCopy + ` WHERE fixes.tag <> ''`)
	if err != nil {
		return nil, err
	}
	st := []store.Stmt{{SQL: "DELETE FROM tags WHERE tag = ? COLLATE NOCASE", Args: []any{tag}}}
	for _, r := range fixes {
		all := strings.Split(store.Str(r["tag"]), ",")
		left := slices.DeleteFunc(slices.Clone(all), func(t string) bool { return strings.EqualFold(t, tag) })
		switch {
		case len(left) == len(all):
		case len(left) == 0:
			if p := store.Str(r["place"]); p != "" && !slices.Contains(kept, p) {
				kept = append(kept, p)
			}
			st = append(st, // the copy first: it is found by comparing with the fix
				store.Stmt{SQL: "UPDATE nets SET lat = NULL, lon = NULL, acc = NULL, ssid = '' WHERE place = '' AND EXISTS " +
					"(SELECT 1 FROM fixes WHERE fixes.rowid = ? AND " + isCopy + ")", Args: []any{store.Int(r["id"])}},
				store.Stmt{SQL: wipeFix + ", tag = '' WHERE rowid = ?", Args: []any{store.Int(r["id"])}})
		default:
			st = append(st, store.Stmt{SQL: "UPDATE fixes SET tag = ? WHERE rowid = ?", Args: []any{strings.Join(left, ","), store.Int(r["id"])}})
		}
	}
	if store.Int(tags[0]["n"]) == 0 && len(st) == 1 {
		return nil, fmt.Errorf("no tag +%s", tag)
	}
	return kept, s.Exec(st...)
}

// relabel renames a place, or removes the name when to is "".
func relabel(s store.Store, from, to string) error {
	nets, err := loadNets(s)
	if err != nil {
		return err
	}
	var st []store.Stmt
	for _, k := range nets {
		switch {
		case k.Place == "":
		case strings.EqualFold(k.Place, from):
			st = append(st, store.Stmt{SQL: "UPDATE nets SET place = ? WHERE key = ?", Args: []any{to, k.Key}})
			if to == "" { // forgotten: where it was goes too, except spots that belong to a +tag
				st = append(st,
					store.Stmt{SQL: "UPDATE nets SET lat = NULL, lon = NULL, acc = NULL, ssid = '' WHERE key = ?", Args: []any{k.Key}},
					store.Stmt{SQL: wipeFix + " WHERE net = ? AND coalesce(tag, '') = ''", Args: []any{k.Key}})
			}
		case strings.EqualFold(k.Place, to):
			return fmt.Errorf("%w: %s is in use (%s)\n  to merge, name this network with: netcheck place save %s --add --force", errConflict, k.Place, k, k.Place)
		}
	}
	if len(st) == 0 {
		return fmt.Errorf("no place named %s", from)
	}
	return s.Exec(st...)
}

func writePlace(w io.Writer, fp netFP, m placeMatch, verbose, asJSON bool) {
	if asJSON {
		out := map[string]any{"place": m.Name, "inferred": m.Inferred, "why": m.Why, "id": fp.id(), "strong": strongID(fp.id()),
			"mac": fp.MAC, "gateway": fp.GW, "lan": fp.LAN, "dhcp": fp.DHCP, "domain": fp.Domain, "devices": append([]string{}, fp.Devs...), "tags": append([]string{}, m.Tags...)}
		if m.Net != nil {
			out["runs"], out["first"], out["last"] = m.Net.Runs, m.Net.First, m.Net.Last
			if f := m.Net.Fix; f != nil {
				out["lat"], out["lon"], out["acc"], out["ssid"] = f.Lat, f.Lon, f.Acc, f.SSID
			}
		}
		out["travels"], _ = travels(fp, m.Net)
		if m.Net != nil && len(m.Net.Fixes) > 0 && m.Net.Fixes[0].Err == "" {
			f := m.Net.Fixes[0]
			out["last_fix"] = map[string]any{"lat": f.Lat, "lon": f.Lon, "acc": f.Acc, "at": f.At, "tag": f.Tag}
		}
		_ = json.NewEncoder(w).Encode(out)
		return
	}
	if l := m.label(); l != "" {
		fmt.Fprint(w, l, " ")
	}
	fmt.Fprintln(w, termSafe(strings.ReplaceAll(fp.id(), " ", "_"))) // always one field
	row := func(k, v string) {
		if v != "" {
			fmt.Fprintf(w, "  %-8s %s\n", k, termSafe(v))
		}
	}
	if !verbose || fp.id() == "none" {
		return
	}
	row("why", m.Why)
	row("lan", fp.LAN)
	row("gateway", strings.TrimSpace(fp.GW+" "+fp.MAC))
	row("dhcp", strings.TrimSpace(fp.DHCP+" "+fp.Domain))
	if yes, why := travels(fp, m.Net); yes {
		row("travels", why)
	}
	row("devices", fmt.Sprintf("%d with a lasting MAC", len(fp.Devs)))
	if k := m.Net; k != nil {
		row("seen", fmt.Sprintf("%d runs, %s to %s", k.Runs, k.First.Local().Format("2006-01-02"), k.Last.Local().Format("2006-01-02")))
		if k.Fix != nil {
			row("saved at", k.Fix.String())
		} else if len(k.Fixes) > 0 && k.Fixes[0].Err == "" {
			f := k.Fixes[0]
			at := f.String() + "  " + f.At.Local().Format("2006-01-02 15:04")
			if f.Tag != "" {
				at += "  +" + strings.ReplaceAll(f.Tag, ",", " +")
			}
			row("last fix", at)
		}
		row("tagged", tagCounts(k.Tags))
	}
	if m.Name == "" {
		row("name it", "netcheck place save NAME")
	}
}

// tagCounts: "+cafe×3 +airport", newest first.
func tagCounts(ts []tagNote) string {
	var order []string
	n := map[string]int{}
	for _, t := range ts {
		if n[t.Tag]++; n[t.Tag] == 1 {
			order = append(order, t.Tag)
		}
	}
	for i, t := range order {
		order[i] = "+" + t
		if n[t] > 1 {
			order[i] += fmt.Sprintf("×%d", n[t])
		}
	}
	return strings.Join(order, " ")
}

func writePlaces(w io.Writer, nets []knownNet, asJSON bool) {
	if asJSON {
		enc := json.NewEncoder(w)
		for _, k := range nets {
			_ = enc.Encode(map[string]any{"place": k.Place, "id": k.Key, "gateway": k.GW, "lan": k.LAN, "dhcp": k.DHCP,
				"domain": k.Domain, "devices": len(k.Devs), "runs": k.Runs, "first": k.First, "last": k.Last, "tags": tagCounts(k.Tags)})
		}
		return
	}
	if len(nets) == 0 {
		fmt.Fprintln(w, "no networks learned yet: any logged run learns the one it is on")
		return
	}
	fmt.Fprintf(w, "%-14s %-22s %-18s %-16s %4s %4s  %s\n", "place", "id", "lan", "domain", "devs", "runs", "last")
	for _, k := range nets {
		l := fmt.Sprintf("%-14s %-22s %-18s %-16s %4d %4d  %s", trunc(orDash(k.Place), 14), termSafe(k.Key), orDash(k.LAN),
			trunc(orDash(termSafe(k.Domain)), 16), len(k.Devs), k.Runs, k.Last.Local().Format("2006-01-02 15:04"))
		if t := tagCounts(k.Tags); t != "" {
			l += "  " + t
		}
		fmt.Fprintln(w, l)
	}
}
