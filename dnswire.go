package main

// A minimal DNS wire codec: one question out, A/AAAA/TXT/PTR back. net.Resolver
// can't send CHAOS-class or arbitrary TXT queries to a chosen server, and it
// discards some real routers' PTR replies (see routerPTR in the test), so the
// pub and arp phases speak the protocol directly. Parsing is strict about bounds
// (every short or overrunning packet is an error) and lenient about semantics
// (answers count in any section; RD/RA/AA are not required).

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"strings"
	"time"
)

const (
	qtA    uint16 = 1
	qtPTR  uint16 = 12
	qtTXT  uint16 = 16
	qtAAAA uint16 = 28
	qcIN   uint16 = 1
	qcCH   uint16 = 3
)

var errShort = errors.New("dns: short packet")

// buildQuery encodes a standard query with RD set and one question, no EDNS
// (some home routers mangle OPT records).
func buildQuery(id uint16, name string, qtype, qclass uint16) ([]byte, error) {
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

type dnsRR struct {
	Name        string
	Type, Class uint16
	TTL         uint32
	IP          netip.Addr // A, AAAA
	TXT         []string   // TXT
	Target      string     // PTR
	Section     int        // 1 answer, 2 authority, 3 additional
}

type dnsMsg struct {
	ID        uint16
	QR, TC    bool
	RCode     int
	Questions int
	Answers   []dnsRR // every section, in order; Section says which
}

func parseMsg(b []byte) (*dnsMsg, error) {
	if len(b) < 12 {
		return nil, errShort
	}
	m := &dnsMsg{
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

func readRR(b []byte, off int) (dnsRR, int, error) {
	var rr dnsRR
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
	case qtA:
		if rdLen == 4 {
			rr.IP = netip.AddrFrom4([4]byte(rd))
		}
	case qtAAAA:
		if rdLen == 16 {
			rr.IP = netip.AddrFrom16([16]byte(rd))
		}
	case qtTXT:
		for i := 0; i < len(rd); {
			l := int(rd[i])
			if i+1+l > len(rd) {
				return rr, 0, errors.New("dns: TXT string overruns rdata")
			}
			rr.TXT = append(rr.TXT, string(rd[i+1:i+1+l]))
			i += 1 + l
		}
	case qtPTR:
		t, end, err := readName(b, off)
		if err != nil {
			return rr, 0, err
		}
		if end > off+rdLen {
			return rr, 0, errors.New("dns: PTR name overruns rdata")
		}
		rr.Target = t
	}
	return rr, off + rdLen, nil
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

// firstIP: the first address in an A/AAAA record, or the first TXT string that
// parses as an address (whoami-style answers), in any section.
func (m *dnsMsg) firstIP() string {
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

// ptr: the target of a PTR whose owner is name, from any section.
func (m *dnsMsg) ptr(name string) string {
	want := strings.ToLower(strings.TrimSuffix(name, ".")) + "."
	for _, rr := range m.Answers {
		if rr.Type == qtPTR && strings.ToLower(rr.Name) == want && rr.Target != "" {
			return rr.Target
		}
	}
	return ""
}

func rcodeName(c int) string {
	if n, ok := map[int]string{0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}[c]; ok {
		return n
	}
	return fmt.Sprintf("RCODE%d", c)
}

// dnsExchange sends one UDP query to server:53 and waits for the reply with a
// matching ID until ctx ends. Stray or malformed datagrams are skipped.
func dnsExchange(ctx context.Context, server, name string, qtype, qclass uint16) (*dnsMsg, error) {
	id := uint16(rand.Uint32())
	q, err := buildQuery(id, name, qtype, qclass)
	if err != nil {
		return nil, err
	}
	c, err := (&net.Dialer{}).DialContext(ctx, "udp", net.JoinHostPort(server, "53"))
	if err != nil {
		return nil, err
	}
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}
	stop := context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	if _, err := c.Write(q); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	for {
		n, err := c.Read(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, err
		}
		m, perr := parseMsg(buf[:n])
		if perr != nil || m.ID != id || !m.QR {
			continue
		}
		return m, nil
	}
}
