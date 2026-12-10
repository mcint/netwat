package main

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"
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
	got, err := buildQuery(0x1234, "whoami.cloudflare", qtTXT, qcCH)
	if err != nil {
		t.Fatal(err)
	}
	want := unhex(t, `1234 0100 0001 0000 0000 0000
		06 77686f616d69 0a 636c6f7564666c617265 00  0010 0003`)
	if !bytes.Equal(got, want) {
		t.Fatalf("query\n got %x\nwant %x", got, want)
	}
	// a trailing dot is the same name
	dot, _ := buildQuery(0x1234, "whoami.cloudflare.", qtTXT, qcCH)
	if !bytes.Equal(dot, want) {
		t.Fatalf("trailing dot changed the query: %x", dot)
	}
}

func TestBuildQueryRejectsBadNames(t *testing.T) {
	for _, n := range []string{"", "a..b", strings.Repeat("x", 64) + ".com", strings.Repeat("abcdefghi.", 26) + "com"} {
		if _, err := buildQuery(1, n, qtA, qcIN); err == nil {
			t.Errorf("%q: want error", n)
		}
	}
}

// Cloudflare's whoami answer: TXT CH, the client address as a quoted string.
const cfTXT = `1234 8180 0001 0001 0000 0000
	06 77686f616d69 0a 636c6f7564666c617265 00 0010 0003
	c00c 0010 0003 00000000 000c 0b 3230332e302e3131332e37`

func TestParseTXT(t *testing.T) {
	m, err := parseMsg(unhex(t, cfTXT))
	if err != nil {
		t.Fatal(err)
	}
	if m.ID != 0x1234 || !m.QR || m.RCode != 0 || len(m.Answers) != 1 {
		t.Fatalf("header: %+v", m)
	}
	a := m.Answers[0]
	if a.Name != "whoami.cloudflare." || a.Type != qtTXT || a.Class != qcCH {
		t.Fatalf("rr: %+v", a)
	}
	if got := strings.Join(a.TXT, "|"); got != "203.0.113.7" {
		t.Fatalf("txt %q", got)
	}
	if ip := m.firstIP(); ip != "203.0.113.7" {
		t.Fatalf("firstIP %q", ip)
	}
}

func TestParseA(t *testing.T) {
	m, err := parseMsg(unhex(t, `beef 8180 0001 0001 0000 0000
		04 6d796970 07 6f70656e646e73 03 636f6d 00 0001 0001
		c00c 0001 0001 00000000 0004 cb007109`))
	if err != nil {
		t.Fatal(err)
	}
	if ip := m.firstIP(); ip != "203.0.113.9" {
		t.Fatalf("A %q", ip)
	}
}

func TestParseAAAA(t *testing.T) {
	m, err := parseMsg(unhex(t, `beef 8180 0001 0001 0000 0000
		04 6d796970 07 6f70656e646e73 03 636f6d 00 001c 0001
		c00c 001c 0001 00000000 0010 20010db8000000000000000000000042`))
	if err != nil {
		t.Fatal(err)
	}
	if ip := m.firstIP(); ip != "2001:db8::42" {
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
	m, err := parseMsg(unhex(t, routerPTR))
	if err != nil {
		t.Fatal(err)
	}
	if got := m.ptr("1.42.168.192.in-addr.arpa."); got != "ControlPanel.Home." {
		t.Fatalf("ptr %q", got)
	}
}

// A PTR filed under additional (seen with EDNS on the same router per dig's
// "malformed" warning) still counts when its owner matches the question.
func TestPTRAnySection(t *testing.T) {
	m, err := parseMsg(unhex(t, `abcd 8000 0001 0000 0000 0001
		01 31 02 3432 03 313638 03 313932 07 696e2d61646472 04 61727061 00 000c 0001
		c00c 000c 0001 00000e10 0008 06 726f75746572 00`))
	if err != nil {
		t.Fatal(err)
	}
	if got := m.ptr("1.42.168.192.IN-ADDR.ARPA"); got != "router." {
		t.Fatalf("ptr %q", got)
	}
}

func TestParseShortAndTruncated(t *testing.T) {
	full := unhex(t, cfTXT)
	for n := 0; n < len(full); n++ {
		if _, err := parseMsg(full[:n]); err == nil {
			t.Errorf("len %d: want error for a short packet", n)
		}
	}
}

func TestParseTCFlag(t *testing.T) {
	m, err := parseMsg(unhex(t, `1234 8380 0001 0000 0000 0000
		06 77686f616d69 0a 636c6f7564666c617265 00 0010 0003`))
	if err != nil {
		t.Fatal(err)
	}
	if !m.TC {
		t.Fatal("TC not set")
	}
}

func TestParseRCode(t *testing.T) {
	m, err := parseMsg(unhex(t, `1234 8185 0001 0000 0000 0000
		06 77686f616d69 0a 636c6f7564666c617265 00 0010 0003`))
	if err != nil {
		t.Fatal(err)
	}
	if m.RCode != 5 || rcodeName(m.RCode) != "REFUSED" {
		t.Fatalf("rcode %d %s", m.RCode, rcodeName(m.RCode))
	}
}

func TestParsePointerLoop(t *testing.T) {
	// the question name is a pointer to itself
	if _, err := parseMsg(unhex(t, `1234 8180 0001 0000 0000 0000 c00c 0010 0003`)); err == nil {
		t.Fatal("want error for a compression loop")
	}
	// a forward pointer past the end
	if _, err := parseMsg(unhex(t, `1234 8180 0001 0000 0000 0000 c0ff 0010 0003`)); err == nil {
		t.Fatal("want error for an out-of-range pointer")
	}
}

func TestParseTXTOverrun(t *testing.T) {
	// a TXT string length (0x20) longer than its rdata (0x0c)
	if _, err := parseMsg(unhex(t, `1234 8180 0001 0001 0000 0000
		06 77686f616d69 0a 636c6f7564666c617265 00 0010 0003
		c00c 0010 0003 00000000 000c 20 3230332e302e3131332e37`)); err == nil {
		t.Fatal("want error for a TXT string overrunning rdata")
	}
}

func FuzzParseMsg(f *testing.F) {
	f.Add(unhex(&testing.T{}, cfTXT))
	f.Add(unhex(&testing.T{}, routerPTR))
	f.Fuzz(func(t *testing.T, b []byte) { _, _ = parseMsg(b) })
}
