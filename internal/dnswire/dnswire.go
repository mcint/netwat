package dnswire

// A minimal DNS wire codec: one question out, A/AAAA/TXT/PTR back, plus the
// record types dns(…) can ask for (rrTypes), each decoded into a short
// Summary. net.Resolver can't send CHAOS-class or arbitrary-type queries to a
// chosen server, and it discards some real routers' PTR replies (see routerPTR
// in the test), so the pub and arp phases, and typed dns rows, speak the
// protocol directly. Parsing is strict about bounds (every short or
// overrunning packet is an error) and lenient about semantics (answers count
// in any section; RD/RA/AA are not required).

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

const (
	TypeA     uint16 = 1
	TypeNS    uint16 = 2
	qtCNAME   uint16 = 5
	TypeSOA   uint16 = 6
	TypePTR   uint16 = 12
	qtMX      uint16 = 15
	TypeTXT   uint16 = 16
	TypeAAAA  uint16 = 28
	qtSVCB    uint16 = 64
	TypeHTTPS uint16 = 65
	qtCAA     uint16 = 257
	ClassIN   uint16 = 1
	ClassCH   uint16 = 3
)

// rrTypes: the record types a dns(…) parameter can name, in display order.
var rrTypes = []struct {
	name string
	code uint16
}{
	{"A", TypeA}, {"AAAA", TypeAAAA}, {"HTTPS", TypeHTTPS}, {"SVCB", qtSVCB}, {"TXT", TypeTXT},
	{"MX", qtMX}, {"NS", TypeNS}, {"CNAME", qtCNAME}, {"SOA", TypeSOA}, {"CAA", qtCAA},
}

// LookupType looks a type name up, case-insensitively; canon is its upper-case name.
func LookupType(name string) (code uint16, canon string, ok bool) {
	for _, t := range rrTypes {
		if strings.EqualFold(t.name, name) {
			return t.code, t.name, true
		}
	}
	return 0, "", false
}

func TypeNames() string {
	var ns []string
	for _, t := range rrTypes {
		ns = append(ns, t.name)
	}
	return strings.Join(ns, " ")
}

var errShort = errors.New("dns: short packet")

// BuildQuery encodes a standard query with RD set and one question, no EDNS
// (some home routers mangle OPT records).
func BuildQuery(id uint16, name string, qtype, qclass uint16) ([]byte, error) {
	b := make([]byte, 12, 64)
	binary.BigEndian.PutUint16(b[0:], id)
	b[2] = 0x01 // RD
	binary.BigEndian.PutUint16(b[4:], 1)
	name = strings.TrimSuffix(name, ".")
	if name == "" {
		return nil, errors.New("dns: empty name")
	}
	n := 1
	for _, l := range strings.Split(name, ".") {
		if l == "" || len(l) > 63 {
			return nil, fmt.Errorf("dns: bad label in %q", name)
		}
		n += 1 + len(l)
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	if n > 255 {
		return nil, fmt.Errorf("dns: name too long: %q", name)
	}
	b = append(b, 0)
	b = binary.BigEndian.AppendUint16(b, qtype)
	b = binary.BigEndian.AppendUint16(b, qclass)
	return b, nil
}

type RR struct {
	Name        string
	Type, Class uint16
	TTL         uint32
	IP          netip.Addr // A, AAAA
	TXT         []string   // TXT
	Target      string     // PTR, NS, CNAME, MX exchange, SVCB/HTTPS target, SOA mname
	Pref        uint16     // MX preference, SVCB/HTTPS priority
	Serial      uint32     // SOA
	Params      []string   // SVCB/HTTPS: "alpn=h3,h2", "ipv4hint=…", …
	Flags       uint8      // CAA
	Tag, Value  string     // CAA
	Section     int        // 1 answer, 2 authority, 3 additional
}

type Msg struct {
	ID        uint16
	QR, TC    bool
	RCode     int
	Questions int
	Answers   []RR // every section, in order; Section says which
}

func ParseMsg(b []byte) (*Msg, error) {
	if len(b) < 12 {
		return nil, errShort
	}
	m := &Msg{
		ID:    binary.BigEndian.Uint16(b[0:]),
		QR:    b[2]&0x80 != 0,
		TC:    b[2]&0x02 != 0,
		RCode: int(b[3] & 0x0f),
	}
	qd := int(binary.BigEndian.Uint16(b[4:]))
	counts := [3]int{int(binary.BigEndian.Uint16(b[6:])), int(binary.BigEndian.Uint16(b[8:])), int(binary.BigEndian.Uint16(b[10:]))}
	off := 12
	for i := 0; i < qd; i++ {
		_, n, err := readName(b, off)
		if err != nil {
			return nil, err
		}
		off = n + 4
		if off > len(b) {
			return nil, errShort
		}
	}
	m.Questions = qd
	for sec, c := range counts {
		for i := 0; i < c; i++ {
			rr, n, err := readRR(b, off)
			if err != nil {
				if m.TC {
					return m, nil // truncated by the server: keep what arrived whole
				}
				return nil, err
			}
			rr.Section = sec + 1
			m.Answers = append(m.Answers, rr)
			off = n
		}
	}
	return m, nil
}

func readRR(b []byte, off int) (RR, int, error) {
	var rr RR
	name, off, err := readName(b, off)
	if err != nil {
		return rr, 0, err
	}
	if off+10 > len(b) {
		return rr, 0, errShort
	}
	rr.Name = name
	rr.Type = binary.BigEndian.Uint16(b[off:])
	rr.Class = binary.BigEndian.Uint16(b[off+2:])
	rr.TTL = binary.BigEndian.Uint32(b[off+4:])
	rdLen := int(binary.BigEndian.Uint16(b[off+8:]))
	off += 10
	if off+rdLen > len(b) {
		return rr, 0, errShort
	}
	rd := b[off : off+rdLen]
	switch rr.Type {
	case TypeA:
		if rdLen == 4 {
			rr.IP = netip.AddrFrom4([4]byte(rd))
		}
	case TypeAAAA:
		if rdLen == 16 {
			rr.IP = netip.AddrFrom16([16]byte(rd))
		}
	case TypeTXT:
		for i := 0; i < len(rd); {
			l := int(rd[i])
			if i+1+l > len(rd) {
				return rr, 0, errors.New("dns: TXT string overruns rdata")
			}
			rr.TXT = append(rr.TXT, string(rd[i+1:i+1+l]))
			i += 1 + l
		}
	case TypePTR, TypeNS, qtCNAME:
		t, end, err := readName(b, off)
		if err != nil {
			return rr, 0, err
		}
		if end > off+rdLen {
			return rr, 0, errors.New("dns: name overruns rdata")
		}
		rr.Target = t
	case qtMX, qtSVCB, TypeHTTPS:
		if rdLen < 3 {
			return rr, 0, errors.New("dns: short rdata")
		}
		rr.Pref = binary.BigEndian.Uint16(rd)
		t, end, err := readName(b, off+2)
		if err != nil {
			return rr, 0, err
		}
		if end > off+rdLen {
			return rr, 0, errors.New("dns: name overruns rdata")
		}
		rr.Target = t
		if rr.Type != qtMX {
			if rr.Params, err = svcParams(b[end : off+rdLen]); err != nil {
				return rr, 0, err
			}
		}
	case TypeSOA:
		m, end, err := readName(b, off)
		if err != nil {
			return rr, 0, err
		}
		if end > off+rdLen {
			return rr, 0, errors.New("dns: SOA overruns rdata")
		}
		if _, end, err = readName(b, end); err != nil { // rname
			return rr, 0, err
		}
		if end+20 > off+rdLen {
			return rr, 0, errors.New("dns: SOA overruns rdata")
		}
		rr.Target, rr.Serial = m, binary.BigEndian.Uint32(b[end:])
	case qtCAA:
		if rdLen < 2 || 2+int(rd[1]) > rdLen {
			return rr, 0, errors.New("dns: CAA tag overruns rdata")
		}
		rr.Flags, rr.Tag, rr.Value = rd[0], string(rd[2:2+int(rd[1])]), string(rd[2+int(rd[1]):])
	}
	return rr, off + rdLen, nil
}

// svcParams decodes SVCB/HTTPS key=value pairs (RFC 9460 §2.2): alpn, port and
// the address hints in full; other keys by name, or as keyN.
func svcParams(p []byte) ([]string, error) {
	var out []string
	for len(p) > 0 {
		if len(p) < 4 {
			return nil, errors.New("dns: short SvcParam")
		}
		key, l := binary.BigEndian.Uint16(p), int(binary.BigEndian.Uint16(p[2:]))
		if 4+l > len(p) {
			return nil, errors.New("dns: SvcParam overruns rdata")
		}
		v := p[4 : 4+l]
		p = p[4+l:]
		var vs []string
		switch key {
		case 0:
			out = append(out, "mandatory")
		case 1:
			for i := 0; i < len(v); {
				n := int(v[i])
				if i+1+n > len(v) {
					return nil, errors.New("dns: alpn overruns SvcParam")
				}
				vs = append(vs, string(v[i+1:i+1+n]))
				i += 1 + n
			}
			out = append(out, "alpn="+strings.Join(vs, ","))
		case 2:
			out = append(out, "no-default-alpn")
		case 3:
			if l != 2 {
				return nil, errors.New("dns: bad port SvcParam")
			}
			out = append(out, fmt.Sprintf("port=%d", binary.BigEndian.Uint16(v)))
		case 4, 6:
			n, name := 4, "ipv4hint="
			if key == 6 {
				n, name = 16, "ipv6hint="
			}
			if l == 0 || l%n != 0 {
				return nil, errors.New("dns: bad address hint")
			}
			for i := 0; i < l; i += n {
				a, _ := netip.AddrFromSlice(v[i : i+n])
				vs = append(vs, a.String())
			}
			out = append(out, name+strings.Join(vs, ","))
		case 5:
			out = append(out, "ech")
		default:
			out = append(out, fmt.Sprintf("key%d", key))
		}
	}
	return out, nil
}

// Summary: one record's rdata in brief, much as dig shows it.
func (rr RR) summary() string {
	switch rr.Type {
	case TypeA, TypeAAAA:
		if rr.IP.IsValid() {
			return rr.IP.String()
		}
		return ""
	case TypeTXT:
		var qs []string
		for _, s := range rr.TXT {
			qs = append(qs, strconv.Quote(s))
		}
		return strings.Join(qs, " ")
	case qtMX:
		return fmt.Sprintf("%d %s", rr.Pref, rr.Target)
	case qtSVCB, TypeHTTPS:
		return strings.Join(append([]string{fmt.Sprint(rr.Pref), rr.Target}, rr.Params...), " ")
	case TypeSOA:
		return fmt.Sprintf("%s serial %d", rr.Target, rr.Serial)
	case qtCAA:
		return fmt.Sprintf("%d %s %s", rr.Flags, rr.Tag, strconv.Quote(rr.Value))
	}
	return rr.Target
}

// summary: the first answer-section record of qtype in brief, with "+N" for
// the rest (as ipSummary does); "" when there is none.
func (m *Msg) Summary(qtype uint16) string {
	var rrs []RR
	for _, rr := range m.Answers {
		if rr.Section == 1 && rr.Type == qtype {
			rrs = append(rrs, rr)
		}
	}
	if len(rrs) == 0 {
		return ""
	}
	s := rrs[0].summary()
	if len(rrs) > 1 {
		s += fmt.Sprintf(" +%d", len(rrs)-1)
	}
	return s
}

// readName decodes a possibly compressed name at off; it returns the name with
// a trailing dot and the offset just past the name's in-place bytes.
func readName(b []byte, off int) (string, int, error) {
	var sb strings.Builder
	end, hops := -1, 0
	for {
		if off >= len(b) {
			return "", 0, errShort
		}
		l := int(b[off])
		switch {
		case l == 0:
			if end < 0 {
				end = off + 1
			}
			if sb.Len() == 0 {
				sb.WriteByte('.')
			}
			return sb.String(), end, nil
		case l&0xc0 == 0xc0:
			if off+1 >= len(b) {
				return "", 0, errShort
			}
			if hops++; hops > 16 {
				return "", 0, errors.New("dns: compression loop")
			}
			if end < 0 {
				end = off + 2
			}
			off = int(binary.BigEndian.Uint16(b[off:]) & 0x3fff)
		case l&0xc0 != 0:
			return "", 0, errors.New("dns: bad label type")
		default:
			if off+1+l > len(b) {
				return "", 0, errShort
			}
			sb.Write(b[off+1 : off+1+l])
			sb.WriteByte('.')
			if sb.Len() > 255 {
				return "", 0, errors.New("dns: name too long")
			}
			off += 1 + l
		}
	}
}

// FirstIP: the first address in an A/AAAA record, or the first TXT string that
// parses as an address (whoami-style answers), in any section.
func (m *Msg) FirstIP() string {
	for _, rr := range m.Answers {
		if rr.IP.IsValid() {
			return rr.IP.Unmap().String()
		}
		for _, s := range rr.TXT {
			if a, err := netip.ParseAddr(strings.TrimSpace(s)); err == nil {
				return a.Unmap().String()
			}
		}
	}
	return ""
}

// Ptr: the target of a PTR whose owner is name, from any section.
func (m *Msg) Ptr(name string) string {
	want := strings.ToLower(strings.TrimSuffix(name, ".")) + "."
	for _, rr := range m.Answers {
		if rr.Type == TypePTR && strings.ToLower(rr.Name) == want && rr.Target != "" {
			return rr.Target
		}
	}
	return ""
}

func RCodeName(c int) string {
	if n, ok := map[int]string{0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}[c]; ok {
		return n
	}
	return fmt.Sprintf("RCODE%d", c)
}

// Exchange sends one UDP query to server:53 and waits for the reply with a
// matching ID until ctx ends. Stray or malformed datagrams are skipped.
func Exchange(ctx context.Context, server, name string, qtype, qclass uint16) (*Msg, error) {
	return exchange(ctx, "udp", net.JoinHostPort(server, "53"), name, qtype, qclass)
}

// Query asks server:53 for name/qtype (class IN) over network (udp or
// tcp). A truncated UDP reply is asked again over TCP, as dig does: without
// EDNS a large TXT or HTTPS answer won't fit in 512 bytes. When that retry
// fails, the truncated UDP reply comes back alongside the error, so the
// caller can say "truncated" rather than "no record".
func Query(ctx context.Context, network, server, name string, qtype uint16) (*Msg, error) {
	return QueryAddr(ctx, network, net.JoinHostPort(server, "53"), name, qtype)
}

func QueryAddr(ctx context.Context, network, addr, name string, qtype uint16) (*Msg, error) {
	if network == "tcp" {
		return exchange(ctx, "tcp", addr, name, qtype, ClassIN)
	}
	m, err := exchange(ctx, "udp", addr, name, qtype, ClassIN)
	if err != nil || !m.TC {
		return m, err
	}
	tm, err := exchange(ctx, "tcp", addr, name, qtype, ClassIN)
	if err != nil {
		return m, err
	}
	return tm, nil
}

// exchange: one query to addr over udp or tcp (two-byte length framing, RFC
// 1035 §4.2.2), until ctx ends.
func exchange(ctx context.Context, network, addr, name string, qtype, qclass uint16) (*Msg, error) {
	id := uint16(rand.Uint32())
	q, err := BuildQuery(id, name, qtype, qclass)
	if err != nil {
		return nil, err
	}
	c, err := (&net.Dialer{}).DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}
	stop := context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	fail := func(err error) (*Msg, error) {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	if network == "tcp" {
		m, err := FramedRoundTrip(c, q, id)
		if err != nil {
			return fail(err)
		}
		return m, nil
	}
	if _, err := c.Write(q); err != nil {
		return fail(err)
	}
	buf := make([]byte, 4096)
	for {
		n, err := c.Read(buf)
		if err != nil {
			return fail(err)
		}
		m, perr := ParseMsg(buf[:n])
		if perr != nil || m.ID != id || !m.QR {
			continue
		}
		return m, nil
	}
}

// FramedRoundTrip writes q with two-byte length framing (RFC 1035 §4.2.2,
// also DoT's, RFC 7858 §3.3) and reads one framed reply, which must carry id.
func FramedRoundTrip(c io.ReadWriter, q []byte, id uint16) (*Msg, error) {
	if _, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...)); err != nil {
		return nil, err
	}
	var l [2]byte
	if _, err := io.ReadFull(c, l[:]); err != nil {
		return nil, err
	}
	buf := make([]byte, binary.BigEndian.Uint16(l[:]))
	if _, err := io.ReadFull(c, buf); err != nil {
		return nil, err
	}
	m, err := ParseMsg(buf)
	switch {
	case err != nil:
		return nil, err
	case m.ID != id || !m.QR:
		return nil, errors.New("dns: reply does not match the query")
	}
	return m, nil
}
