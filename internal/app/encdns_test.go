package app

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mcint/netcheck/internal/dnswire"
)

// DoT and DoH run against local TLS servers whose certificate (httptest's,
// valid for example.com and 127.0.0.1) is trusted through encRoots; encDial
// sends every dial to the local server and records the address asked for.
// Production leaves encRoots nil (the system roots) and dials directly.

// dnsReply answers a query: an A record 192.0.2.1 for A, NOERROR and no record
// for anything else.
func dnsReply(q []byte) []byte {
	r := append([]byte(nil), q...)
	r[2] |= 0x80 // QR
	r[3] = 0x80  // RA, NOERROR
	if binary.BigEndian.Uint16(q[len(q)-4:]) == dnswire.TypeA {
		binary.BigEndian.PutUint16(r[6:], 1)
		r = append(r, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 1)
	}
	return r
}

// fakeEnc trusts srvCert and routes every encDial to addr; dialled collects
// the addresses the code under test asked for.
func fakeEnc(t *testing.T, srvCert *x509.Certificate, addr string) (dialled func() []string) {
	t.Helper()
	pool := x509.NewCertPool()
	pool.AddCert(srvCert)
	var mu sync.Mutex
	var asked []string
	oldRoots, oldDial := encRoots, encDial
	encRoots = pool
	encDial = func(ctx context.Context, network, a string) (net.Conn, error) {
		mu.Lock()
		asked = append(asked, a)
		mu.Unlock()
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	t.Cleanup(func() { encRoots, encDial = oldRoots, oldDial })
	return func() []string { mu.Lock(); defer mu.Unlock(); return append([]string(nil), asked...) }
}

// dotServer: a TLS listener speaking length-framed DNS (RFC 7858), answering
// every query on a connection.
func dotServer(t *testing.T) (addr string, cert *x509.Certificate) {
	t.Helper()
	hs := httptest.NewUnstartedServer(nil)
	hs.StartTLS() // only for its certificate
	t.Cleanup(hs.Close)
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: hs.TLS.Certificates})
	if err != nil {
		t.Skip("no loopback TCP:", err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				for {
					var n [2]byte
					if _, err := io.ReadFull(c, n[:]); err != nil {
						return
					}
					q := make([]byte, binary.BigEndian.Uint16(n[:]))
					if _, err := io.ReadFull(c, q); err != nil {
						return
					}
					r := dnsReply(q)
					if _, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(r))), r...)); err != nil {
						return
					}
				}
			}(c)
		}
	}()
	return l.Addr().String(), hs.Certificate()
}

func ctx3s(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func TestDoTQuery(t *testing.T) {
	addr, cert := dotServer(t)
	dialled := fakeEnc(t, cert, addr)
	ms, err := dotQuery(ctx3s(t), "9.9.9.9", "example.com", "example.com", []uint16{dnswire.TypeA, dnswire.TypeAAAA})
	if err != nil {
		t.Fatal(err)
	}
	if len(ms) != 2 || ms[0].Summary(dnswire.TypeA) != "192.0.2.1" || ms[1].Summary(dnswire.TypeAAAA) != "" || ms[1].RCode != 0 {
		t.Fatalf("replies %+v", ms)
	}
	if got := strings.Join(dialled(), " "); got != "9.9.9.9:853" {
		t.Errorf("dialled %q, want one connection to 9.9.9.9:853", got)
	}
}

// A certificate that doesn't name the provider's host is a Fail with a
// clear detail: on a network that intercepts TLS this is the signal.
func TestDoTCertNotValidForHost(t *testing.T) {
	addr, cert := dotServer(t)
	fakeEnc(t, cert, addr)
	_, err := dotQuery(ctx3s(t), "9.9.9.9", "dns.quad9.net", "example.com", []uint16{dnswire.TypeA})
	var te *tlsError
	if !errors.As(err, &te) || te.Error() != "TLS: certificate for example.com not valid for dns.quad9.net" {
		t.Fatalf("err %v", err)
	}
}

// Without injected roots the system roots apply: httptest's certificate is
// not trusted.
func TestDoTSystemRootsRejectTestCert(t *testing.T) {
	addr, cert := dotServer(t)
	fakeEnc(t, cert, addr)
	encRoots = nil
	_, err := dotQuery(ctx3s(t), "9.9.9.9", "example.com", "example.com", []uint16{dnswire.TypeA})
	var te *tlsError
	if !errors.As(err, &te) || !strings.HasPrefix(te.Error(), "TLS: certificate for example.com signed by unknown authority") {
		t.Fatalf("err %v", err)
	}
}

func dohServer(t *testing.T, h http.HandlerFunc) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(h)
	srv.EnableHTTP2 = true
	srv.Config.ErrorLog = log.New(io.Discard, "", 0) // the cert-mismatch case logs a handshake error
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

// DoH: POST application/dns-message (RFC 8484 §4.1) to the provider's URL,
// dialling the provider's IP with SNI and Host set to its hostname.
func TestDoHQuery(t *testing.T) {
	var mu sync.Mutex
	var seen []string
	srv := dohServer(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		seen = append(seen, strings.Join([]string{r.Method, r.Host, r.URL.Path, r.Header.Get("Content-Type"), r.Header.Get("Accept"), r.TLS.ServerName}, " "))
		mu.Unlock()
		if len(b) < 12 {
			http.Error(w, "short", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(dnsReply(b))
	})
	dialled := fakeEnc(t, srv.Certificate(), srv.Listener.Addr().String())
	ms, err := dohQuery(ctx3s(t), "9.9.9.9", "https://example.com/dns-query", "example.com", []uint16{dnswire.TypeA, dnswire.TypeAAAA})
	if err != nil {
		t.Fatal(err)
	}
	if len(ms) != 2 || ms[0].Summary(dnswire.TypeA) != "192.0.2.1" || ms[1].Summary(dnswire.TypeAAAA) != "" {
		t.Fatalf("replies %+v", ms)
	}
	want := "POST example.com /dns-query application/dns-message application/dns-message example.com"
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 2 || seen[0] != want || seen[1] != want {
		t.Errorf("requests %q, want twice %q", seen, want)
	}
	for _, a := range dialled() {
		if a != "9.9.9.9:443" {
			t.Errorf("dialled %q, want 9.9.9.9:443 (the provider's IP, not its name)", a)
		}
	}
}

func TestDoHCertNotValidForHost(t *testing.T) {
	srv := dohServer(t, func(w http.ResponseWriter, r *http.Request) {})
	fakeEnc(t, srv.Certificate(), srv.Listener.Addr().String())
	_, err := dohQuery(ctx3s(t), "9.9.9.9", "https://dns.quad9.net/dns-query", "example.com", []uint16{dnswire.TypeA})
	var te *tlsError
	if !errors.As(err, &te) || te.Error() != "TLS: certificate for example.com not valid for dns.quad9.net" {
		t.Fatalf("err %v", err)
	}
}

func TestDoHBadAnswers(t *testing.T) {
	for _, c := range []struct {
		name string
		h    http.HandlerFunc
		want string
	}{
		{"status", func(w http.ResponseWriter, r *http.Request) { http.Error(w, "no", http.StatusInternalServerError) }, "HTTP 500"},
		{"type", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("<html>portal</html>")) }, "not application/dns-message"},
		{"garbage", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/dns-message")
			_, _ = w.Write([]byte{1, 2, 3})
		}, "short packet"},
	} {
		srv := dohServer(t, c.h)
		fakeEnc(t, srv.Certificate(), srv.Listener.Addr().String())
		_, err := dohQuery(ctx3s(t), "9.9.9.9", "https://example.com/dns-query", "example.com", []uint16{dnswire.TypeA})
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err %v, want it to contain %q", c.name, err, c.want)
		}
	}
}

// The provider table: well-known IPs map to their DoT host and DoH URL;
// other addresses have neither.
func TestEncEndpoints(t *testing.T) {
	for ip, want := range map[string]string{
		"9.9.9.9":              "dns.quad9.net https://dns.quad9.net/dns-query",
		"2620:fe::fe":          "dns.quad9.net https://dns.quad9.net/dns-query",
		"149.112.112.112":      "dns.quad9.net https://dns.quad9.net/dns-query",
		"1.1.1.1":              "one.one.one.one https://cloudflare-dns.com/dns-query",
		"2606:4700:4700::1111": "one.one.one.one https://cloudflare-dns.com/dns-query",
		"8.8.8.8":              "dns.google https://dns.google/dns-query",
		"2001:4860:4860::8888": "dns.google https://dns.google/dns-query",
	} {
		e, ok := encEndpoints[ip]
		if !ok || e.dot+" "+e.doh != want {
			t.Errorf("%s: %+v", ip, e)
		}
	}
	for _, ip := range []string{"192.168.1.1", "100.100.100.100", "9.9.9.10"} {
		if _, ok := encEndpoints[ip]; ok {
			t.Errorf("%s should have no DoT/DoH endpoint", ip)
		}
	}
	for _, t0 := range allPublic {
		if _, ok := encEndpoints[t0.ip]; !ok {
			t.Errorf("profile resolver %s has no DoT/DoH endpoint", t0.ip)
		}
	}
}

// lookupRow runs one dns spec through Runner.lookup and returns its row.
func lookupRow(t *testing.T, s probeSpec) Result {
	t.Helper()
	r := newRunner(&Opts{Timeout: 3 * time.Second})
	go func() {
		r.lookup(context.Background(), s)
		close(r.out)
	}()
	var got []Result
	for x := range r.out {
		got = append(got, x)
	}
	if len(got) != 1 {
		t.Fatalf("rows: %+v", got)
	}
	return got[0]
}

// A dot/doh row is named "<label> <ip> <transport> [TYPE]", carries its
// transport, and keeps class public so the dns-pub chip aggregates it.
func TestLookupEncryptedRows(t *testing.T) {
	encEndpoints["192.0.2.53"] = encEndpoint{"example.com", "https://example.com/dns-query"}
	t.Cleanup(func() { delete(encEndpoints, "192.0.2.53") })
	srv := dohServer(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(dnsReply(b))
	})
	fakeEnc(t, srv.Certificate(), srv.Listener.Addr().String())

	x := lookupRow(t, dnsSpec("public", "quad9", "192.0.2.53", "doh", "example.com", false))
	if x.Name != "quad9 doh 192.0.2.53" || x.Transport != "doh" || x.Target != "192.0.2.53:443" || x.Class != "public" ||
		x.Status != OK || x.Detail != "example.com → 192.0.2.1" {
		t.Errorf("doh row %+v", x)
	}
	if a := rowAttrs(x); a.transport != "doh" || a.target != "192.0.2.53" || a.fam != "4" {
		t.Errorf("doh row attrs %+v", a)
	}

	// the real Quad9 entry: the test certificate does not name dns.quad9.net
	x = lookupRow(t, dnsSpec("public", "quad9", "9.9.9.9", "doh", "example.com", false))
	if x.Status != Fail || x.Detail != "example.com  TLS: certificate for example.com not valid for dns.quad9.net" || x.MS != 0 {
		t.Errorf("doh cert row %+v", x)
	}

	addr, cert := dotServer(t)
	fakeEnc(t, cert, addr)
	s := dnsSpec("public", "quad9", "192.0.2.53", "dot", "example.com", false)
	s.qtype = "HTTPS"
	x = lookupRow(t, s)
	if x.Name != "quad9 dot 192.0.2.53 HTTPS" || x.Transport != "dot" || x.Target != "192.0.2.53:853" || x.QType != "HTTPS" ||
		x.Status != OK || x.Detail != "example.com → no HTTPS record" || x.Cmd != hintFor(runtime.GOOS, x, "example.com") {
		t.Errorf("dot typed row %+v", x)
	}
}
