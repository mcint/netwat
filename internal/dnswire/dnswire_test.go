package dnswire

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.Join(strings.Fields(s), ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestBuildQuery(t *testing.T) {
	got, err := BuildQuery(0x1234, "whoami.cloudflare", TypeTXT, ClassCH)
	if err != nil {
		t.Fatal(err)
	}
	want := unhex(t, `1234 0100 0001 0000 0000 0000
		06 77686f616d69 0a 636c6f7564666c617265 00  0010 0003`)
	if !bytes.Equal(got, want) {
		t.Fatalf("query\n got %x\nwant %x", got, want)
	}
	// a trailing dot is the same name
	dot, _ := BuildQuery(0x1234, "whoami.cloudflare.", TypeTXT, ClassCH)
	if !bytes.Equal(dot, want) {
		t.Fatalf("trailing dot changed the query: %x", dot)
	}
}

func TestBuildQueryRejectsBadNames(t *testing.T) {
	for _, n := range []string{"", "a..b", strings.Repeat("x", 64) + ".com", strings.Repeat("abcdefghi.", 26) + "com"} {
		if _, err := BuildQuery(1, n, TypeA, ClassIN); err == nil {
			t.Errorf("%q: want error", n)
		}
	}
}

// Cloudflare's whoami answer: TXT CH, the client address as a quoted string.
const cfTXT = `1234 8180 0001 0001 0000 0000
	06 77686f616d69 0a 636c6f7564666c617265 00 0010 0003
	c00c 0010 0003 00000000 000c 0b 3230332e302e3131332e37`

func TestParseTXT(t *testing.T) {
	m, err := ParseMsg(unhex(t, cfTXT))
	if err != nil {
		t.Fatal(err)
	}
	if m.ID != 0x1234 || !m.QR || m.RCode != 0 || len(m.Answers) != 1 {
		t.Fatalf("header: %+v", m)
	}
	a := m.Answers[0]
	if a.Name != "whoami.cloudflare." || a.Type != TypeTXT || a.Class != ClassCH {
		t.Fatalf("rr: %+v", a)
	}
	if got := strings.Join(a.TXT, "|"); got != "203.0.113.7" {
		t.Fatalf("txt %q", got)
	}
	if ip := m.FirstIP(); ip != "203.0.113.7" {
		t.Fatalf("firstIP %q", ip)
	}
}

func TestParseA(t *testing.T) {
	m, err := ParseMsg(unhex(t, `beef 8180 0001 0001 0000 0000
		04 6d796970 07 6f70656e646e73 03 636f6d 00 0001 0001
		c00c 0001 0001 00000000 0004 cb007109`))
	if err != nil {
		t.Fatal(err)
	}
	if ip := m.FirstIP(); ip != "203.0.113.9" {
		t.Fatalf("A %q", ip)
	}
}

func TestParseAAAA(t *testing.T) {
	m, err := ParseMsg(unhex(t, `beef 8180 0001 0001 0000 0000
		04 6d796970 07 6f70656e646e73 03 636f6d 00 001c 0001
		c00c 001c 0001 00000000 0010 20010db8000000000000000000000042`))
	if err != nil {
		t.Fatal(err)
	}
	if ip := m.FirstIP(); ip != "2001:db8::42" {
		t.Fatalf("AAAA %q", ip)
	}
}

// Real reply from this Mac's home router (SmartRG) to a PTR query without EDNS:
// QR set but neither RD echoed nor RA nor AA. Go's resolver discards it ("no such
// host"); the parser must not.
const routerPTR = `abcd 8000 0001 0001 0000 0000
	01 31 02 3432 03 313638 03 313932 07 696e2d61646472 04 61727061 00 000c 0001
	c00c 000c 0001 6b1a9a9f 0013 0c 436f6e74726f6c50616e656c 04 486f6d65 00`

func TestParsePTRFromRouter(t *testing.T) {
	m, err := ParseMsg(unhex(t, routerPTR))
	if err != nil {
		t.Fatal(err)
	}
	if got := m.Ptr("1.42.168.192.in-addr.arpa."); got != "ControlPanel.Home." {
		t.Fatalf("ptr %q", got)
	}
}

// A PTR filed under additional (seen with EDNS on the same router per dig's
// "malformed" warning) still counts when its owner matches the question.
func TestPTRAnySection(t *testing.T) {
	m, err := ParseMsg(unhex(t, `abcd 8000 0001 0000 0000 0001
		01 31 02 3432 03 313638 03 313932 07 696e2d61646472 04 61727061 00 000c 0001
		c00c 000c 0001 00000e10 0008 06 726f75746572 00`))
	if err != nil {
		t.Fatal(err)
	}
	if got := m.Ptr("1.42.168.192.IN-ADDR.ARPA"); got != "router." {
		t.Fatalf("ptr %q", got)
	}
}

func TestParseShortAndTruncated(t *testing.T) {
	full := unhex(t, cfTXT)
	for n := 0; n < len(full); n++ {
		if _, err := ParseMsg(full[:n]); err == nil {
			t.Errorf("len %d: want error for a short packet", n)
		}
	}
}

func TestParseTCFlag(t *testing.T) {
	m, err := ParseMsg(unhex(t, `1234 8380 0001 0000 0000 0000
		06 77686f616d69 0a 636c6f7564666c617265 00 0010 0003`))
	if err != nil {
		t.Fatal(err)
	}
	if !m.TC {
		t.Fatal("TC not set")
	}
}

func TestParseRCode(t *testing.T) {
	m, err := ParseMsg(unhex(t, `1234 8185 0001 0000 0000 0000
		06 77686f616d69 0a 636c6f7564666c617265 00 0010 0003`))
	if err != nil {
		t.Fatal(err)
	}
	if m.RCode != 5 || RCodeName(m.RCode) != "REFUSED" {
		t.Fatalf("rcode %d %s", m.RCode, RCodeName(m.RCode))
	}
}

func TestParsePointerLoop(t *testing.T) {
	// the question name is a pointer to itself
	if _, err := ParseMsg(unhex(t, `1234 8180 0001 0000 0000 0000 c00c 0010 0003`)); err == nil {
		t.Fatal("want error for a compression loop")
	}
	// a forward pointer past the end
	if _, err := ParseMsg(unhex(t, `1234 8180 0001 0000 0000 0000 c0ff 0010 0003`)); err == nil {
		t.Fatal("want error for an out-of-range pointer")
	}
}

func TestParseTXTOverrun(t *testing.T) {
	// a TXT string length (0x20) longer than its rdata (0x0c)
	if _, err := ParseMsg(unhex(t, `1234 8180 0001 0001 0000 0000
		06 77686f616d69 0a 636c6f7564666c617265 00 0010 0003
		c00c 0010 0003 00000000 000c 20 3230332e302e3131332e37`)); err == nil {
		t.Fatal("want error for a TXT string overrunning rdata")
	}
}

func FuzzParseMsg(f *testing.F) {
	f.Add(unhex(&testing.T{}, cfTXT))
	f.Add(unhex(&testing.T{}, routerPTR))
	f.Fuzz(func(t *testing.T, b []byte) { _, _ = ParseMsg(b) })
}

// Record types beyond A/AAAA (docs/specs/cli.md § Probe filters, Phase
// parameters): each fixture is a hand-built answer to a query for
// example.com, its rdata decoded into the row's short summary.
const exQ = `07 6578616d706c65 03 636f6d 00`

func TestRRTypeNames(t *testing.T) {
	for _, c := range []struct {
		name string
		code uint16
	}{{"A", 1}, {"aaaa", 28}, {"Https", 65}, {"SVCB", 64}, {"txt", 16}, {"MX", 15}, {"NS", 2}, {"CNAME", 5}, {"SOA", 6}, {"caa", 257}} {
		code, canon, ok := LookupType(c.name)
		if !ok || code != c.code || canon != strings.ToUpper(c.name) {
			t.Errorf("%s: got %d %q %v", c.name, code, canon, ok)
		}
	}
	if _, _, ok := LookupType("PTR"); ok {
		t.Error("PTR is not a selectable type")
	}
}

func TestBuildQueryHTTPS(t *testing.T) {
	got, err := BuildQuery(0x1234, "example.com", TypeHTTPS, ClassIN)
	if err != nil {
		t.Fatal(err)
	}
	want := unhex(t, `1234 0100 0001 0000 0000 0000 `+exQ+` 0041 0001`)
	if !bytes.Equal(got, want) {
		t.Fatalf("query\n got %x\nwant %x", got, want)
	}
}

func TestParseRecordTypes(t *testing.T) {
	cases := []struct {
		name, qt, hex, want string
	}{
		{"HTTPS", "HTTPS", `1234 8180 0001 0001 0000 0000 ` + exQ + ` 0041 0001
			c00c 0041 0001 0000012c 002d
			0001 00
			0001 0006 02 6833 02 6832
			0004 0008 c0000201 c0000202
			0006 0010 20010db8000000000000000000000001`,
			"1 . alpn=h3,h2 ipv4hint=192.0.2.1,192.0.2.2 ipv6hint=2001:db8::1"},
		{"SVCB", "SVCB", `1234 8180 0001 0001 0000 0000 ` + exQ + ` 0040 0001
			c00c 0040 0001 0000012c 000e
			0001 03 737663 c00c
			0003 0002 0035`,
			"1 svc.example.com. port=53"},
		{"TXT", "TXT", `1234 8180 0001 0002 0000 0000 ` + exQ + ` 0010 0001
			c00c 0010 0001 0000012c 000c 0b 763d73706631202d616c6c
			c00c 0010 0001 0000012c 0006 02 6162 02 6364`,
			`"v=spf1 -all" +1`},
		{"MX", "MX", `1234 8180 0001 0001 0000 0000 ` + exQ + ` 000f 0001
			c00c 000f 0001 0000012c 0009 000a 04 6d61696c c00c`,
			"10 mail.example.com."},
		{"NS", "NS", `1234 8180 0001 0002 0000 0000 ` + exQ + ` 0002 0001
			c00c 0002 0001 0000012c 0006 03 6e7331 c00c
			c00c 0002 0001 0000012c 0006 03 6e7332 c00c`,
			"ns1.example.com. +1"},
		{"CNAME", "CNAME", `1234 8180 0001 0001 0000 0000 ` + exQ + ` 0005 0001
			c00c 0005 0001 0000012c 0006 03 777777 c00c`,
			"www.example.com."},
		{"SOA", "SOA", `1234 8180 0001 0001 0000 0000 ` + exQ + ` 0006 0001
			c00c 0006 0001 0000012c 0027
			03 6e7331 c00c
			0a 686f73746d6173746572 c00c
			78a5a2a9 00001c20 00000e10 00093a80 0000012c`,
			"ns1.example.com. serial 2024121001"},
		{"CAA", "CAA", `1234 8180 0001 0001 0000 0000 ` + exQ + ` 0101 0001
			c00c 0101 0001 0000012c 0016 00 05 6973737565 6c657473656e63727970742e6f7267`,
			`0 issue "letsencrypt.org"`},
		// a CNAME ahead of the asked type: only the asked type summarises
		{"chain", "A", `1234 8180 0001 0002 0000 0000 ` + exQ + ` 0001 0001
			c00c 0005 0001 0000012c 0006 03 777777 c00c
			c029 0001 0001 0000012c 0004 c0000207`,
			"192.0.2.7"},
		// NOERROR with no answer of the type: an empty summary (the row says "no TXT record")
		{"empty", "TXT", `1234 8180 0001 0000 0000 0000 ` + exQ + ` 0010 0001`, ""},
	}
	for _, c := range cases {
		m, err := ParseMsg(unhex(t, c.hex))
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		code, _, _ := LookupType(c.qt)
		if got := m.Summary(code); got != c.want {
			t.Errorf("%s:\n got %q\nwant %q", c.name, got, c.want)
		}
	}
}

// QueryAddr: UDP first; a truncated reply retries over TCP (two-byte
// length framing, RFC 1035 §4.2.2), as dig does. Loopback only.
func TestDNSQueryTCFallsBackToTCP(t *testing.T) {
	uc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skip("no loopback UDP:", err)
	}
	defer uc.Close()
	addr := uc.LocalAddr().String()
	tl, err := net.Listen("tcp", addr)
	if err != nil {
		t.Skip("loopback TCP port taken:", err)
	}
	defer tl.Close()
	reply := func(q []byte, flagsCounts string) []byte {
		r := unhex(t, `0000 `+flagsCounts)
		copy(r, q[:2]) // echo the ID
		return r
	}
	go func() { // UDP: truncated, no answers
		buf := make([]byte, 512)
		n, from, err := uc.ReadFrom(buf)
		if err != nil {
			return
		}
		_, _ = uc.WriteTo(reply(buf[:n], `8380 0001 0000 0000 0000 `+exQ+` 0010 0001`), from)
	}()
	go func() { // TCP: the whole answer
		c, err := tl.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		var l [2]byte
		if _, err := io.ReadFull(c, l[:]); err != nil {
			return
		}
		q := make([]byte, binary.BigEndian.Uint16(l[:]))
		if _, err := io.ReadFull(c, q); err != nil {
			return
		}
		r := reply(q, `8180 0001 0001 0000 0000 `+exQ+` 0010 0001
			c00c 0010 0001 0000012c 000c 0b 763d73706631202d616c6c`)
		_, _ = c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(r))), r...))
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	m, err := QueryAddr(ctx, "udp", addr, "example.com", TypeTXT)
	if err != nil {
		t.Fatal(err)
	}
	if m.TC || m.Summary(TypeTXT) != `"v=spf1 -all"` {
		t.Fatalf("tc=%v summary %q", m.TC, m.Summary(TypeTXT))
	}
}

// A failed TCP retry returns the truncated UDP reply with the error, so the
// row can say "truncated" instead of "no record".
func TestDNSQueryTCRetryFails(t *testing.T) {
	uc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skip("no loopback UDP:", err)
	}
	defer uc.Close()
	go func() {
		buf := make([]byte, 512)
		_, from, err := uc.ReadFrom(buf)
		if err != nil {
			return
		}
		r := unhex(t, `0000 8380 0001 0000 0000 0000 `+exQ+` 0010 0001`)
		copy(r, buf[:2])
		_, _ = uc.WriteTo(r, from)
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	m, err := QueryAddr(ctx, "udp", uc.LocalAddr().String(), "example.com", TypeTXT) // nothing listens on TCP
	if err == nil || m == nil || !m.TC {
		t.Fatalf("want the truncated reply and an error, got m=%+v err=%v", m, err)
	}
}

func TestParseRecordOverruns(t *testing.T) {
	for name, h := range map[string]string{
		// an SVCB param claiming 8 bytes of a 2-byte rest
		"svcb param": `1234 8180 0001 0001 0000 0000 ` + exQ + ` 0040 0001
			c00c 0040 0001 0000012c 0007 0001 00 0003 0008`,
		// an ipv4hint whose length is not a multiple of 4
		"ipv4hint": `1234 8180 0001 0001 0000 0000 ` + exQ + ` 0041 0001
			c00c 0041 0001 0000012c 000a 0001 00 0004 0003 c00002`,
		// an MX shorter than its preference
		"mx": `1234 8180 0001 0001 0000 0000 ` + exQ + ` 000f 0001
			c00c 000f 0001 0000012c 0001 00`,
		// a CAA tag longer than the rdata
		"caa": `1234 8180 0001 0001 0000 0000 ` + exQ + ` 0101 0001
			c00c 0101 0001 0000012c 0003 00 09 69`,
		// an SOA cut before its serial
		"soa": `1234 8180 0001 0001 0000 0000 ` + exQ + ` 0006 0001
			c00c 0006 0001 0000012c 0004 c00c c00c`,
		// an NS name running past its rdata
		"ns": `1234 8180 0001 0001 0000 0000 ` + exQ + ` 0002 0001
			c00c 0002 0001 0000012c 0002 03 6e7331 c00c`,
	} {
		if _, err := ParseMsg(unhex(t, h)); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}
