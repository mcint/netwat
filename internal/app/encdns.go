package app

// Encrypted DNS transports (docs/specs/cli.md § Probe filters, Transports):
// DNS-over-TLS (RFC 7858: TLS to port 853, then the TCP two-byte length
// framing) and DNS-over-HTTPS (RFC 8484: POST application/dns-message). Both
// dial the provider's IP, never its name, so the row tests the transport to
// that server and not the system resolver; the certificate is verified
// against the provider's hostname.

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/mcint/netcheck/internal/dnswire"
)

// encEndpoint: a public resolver's DoT hostname and DoH URL.
type encEndpoint struct{ dot, doh string }

var (
	encQuad9 = encEndpoint{"dns.quad9.net", "https://dns.quad9.net/dns-query"}
	encCF    = encEndpoint{"one.one.one.one", "https://cloudflare-dns.com/dns-query"}
	encG     = encEndpoint{"dns.google", "https://dns.google/dns-query"}
)

// encEndpoints: the well-known IPs that serve DoT and DoH, by IP. An address
// missing here (LAN, tailnet, stub, custom, Quad9's unfiltered 9.9.9.10) gets
// no dot/doh rows.
var encEndpoints = map[string]encEndpoint{
	"9.9.9.9": encQuad9, "149.112.112.112": encQuad9, "2620:fe::fe": encQuad9, "2620:fe::9": encQuad9,
	"1.1.1.1": encCF, "1.0.0.1": encCF, "2606:4700:4700::1111": encCF, "2606:4700:4700::1001": encCF,
	"8.8.8.8": encG, "8.8.4.4": encG, "2001:4860:4860::8888": encG, "2001:4860:4860::8844": encG,
}

// Test seams: production verifies against the system roots (encRoots nil)
// and dials the address it is given.
var (
	encRoots *x509.CertPool
	encDial  = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
)

func encTLS(host string) *tls.Config {
	return &tls.Config{ServerName: host, RootCAs: encRoots, MinVersion: tls.VersionTLS12}
}

// tlsError: a certificate that failed verification, worded for the row. On a
// network that intercepts TLS this is the useful signal, so it says whose
// certificate it was and what it should have been valid for.
type tlsError struct {
	host, msg string
	err       error
}

func (e *tlsError) Error() string { return "TLS: " + e.msg }
func (e *tlsError) Unwrap() error { return e.err }

// certErr rewords a certificate verification failure as a tlsError; other
// errors pass through.
func certErr(host string, err error) error {
	var (
		he x509.HostnameError
		ua x509.UnknownAuthorityError
		ci x509.CertificateInvalidError
	)
	subject := func(c *x509.Certificate) string {
		switch {
		case c == nil:
			return "?"
		case len(c.DNSNames) > 0:
			return c.DNSNames[0]
		case c.Subject.CommonName != "":
			return c.Subject.CommonName
		case len(c.IPAddresses) > 0:
			return c.IPAddresses[0].String()
		}
		return "?"
	}
	switch {
	case errors.As(err, &he):
		return &tlsError{host, fmt.Sprintf("certificate for %s not valid for %s", subject(he.Certificate), host), err}
	case errors.As(err, &ua):
		issuer := ""
		if ua.Cert != nil && ua.Cert.Issuer.CommonName != "" {
			issuer = " (issuer " + ua.Cert.Issuer.CommonName + ")"
		}
		return &tlsError{host, fmt.Sprintf("certificate for %s signed by unknown authority%s", subject(ua.Cert), issuer), err}
	case errors.As(err, &ci):
		why := map[x509.InvalidReason]string{x509.Expired: "expired or not yet valid", x509.NotAuthorizedToSign: "chain not authorized to sign"}[ci.Reason]
		if why == "" {
			why = "invalid"
		}
		return &tlsError{host, fmt.Sprintf("certificate for %s %s", subject(ci.Cert), why), err}
	}
	return err
}

// encQuery asks ip over transport (dot or doh) for name, once per qtype,
// using the provider endpoint encEndpoints names for ip.
func encQuery(ctx context.Context, transport, ip, name string, qtypes []uint16) ([]*dnswire.Msg, error) {
	e, ok := encEndpoints[ip]
	switch {
	case !ok:
		return nil, fmt.Errorf("no %s endpoint known for %s", transport, ip)
	case transport == "dot":
		return dotQuery(ctx, ip, e.dot, name, qtypes)
	}
	return dohQuery(ctx, ip, e.doh, name, qtypes)
}

// encOutcome judges a combined A+AAAA lookup over dot or doh: the addresses
// of both answers; NOERROR with none is OK; NXDOMAIN and other rcodes fail.
func encOutcome(name string, ms []*dnswire.Msg, err error) (Status, string) {
	if err != nil {
		return typedOutcome(name, "A", nil, err)
	}
	var ips []netip.Addr
	for _, m := range ms {
		if m.RCode != 0 {
			return Fail, name + "  " + dnswire.RCodeName(m.RCode)
		}
		for _, rr := range m.Answers {
			if rr.Section == 1 && (rr.Type == dnswire.TypeA || rr.Type == dnswire.TypeAAAA) && rr.IP.IsValid() {
				ips = append(ips, rr.IP)
			}
		}
	}
	if len(ips) == 0 {
		return OK, name + " → no A/AAAA record"
	}
	return OK, name + " → " + ipSummary(ips)
}

// dotQuery asks ip:853 over TLS (ServerName host) for name, once per qtype,
// on one connection. It returns one reply per qtype, in order.
func dotQuery(ctx context.Context, ip, host, name string, qtypes []uint16) ([]*dnswire.Msg, error) {
	raw, err := encDial(ctx, "tcp", net.JoinHostPort(ip, "853"))
	if err != nil {
		return nil, err
	}
	defer raw.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = raw.SetDeadline(dl)
	}
	stop := context.AfterFunc(ctx, func() { _ = raw.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	c := tls.Client(raw, encTLS(host))
	if err := c.HandshakeContext(ctx); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, certErr(host, err)
	}
	var out []*dnswire.Msg
	for _, qt := range qtypes {
		id := uint16(rand.Uint32())
		q, err := dnswire.BuildQuery(id, name, qt, dnswire.ClassIN)
		if err != nil {
			return nil, err
		}
		m, err := dnswire.FramedRoundTrip(c, q, id)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, err
		}
		out = append(out, m)
	}
	return out, nil
}

// dohQuery POSTs name, once per qtype, to the DoH URL u, dialling ip (port
// 443 unless u names one) with SNI and Host set to u's host, and no proxy.
func dohQuery(ctx context.Context, ip, u, name string, qtypes []uint16) ([]*dnswire.Msg, error) {
	pu, err := url.Parse(u)
	if err != nil {
		return nil, err
	}
	host, port := pu.Hostname(), pu.Port()
	if port == "" {
		port = "443"
	}
	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return encDial(ctx, network, net.JoinHostPort(ip, port))
		},
		TLSClientConfig:   encTLS(host),
		ForceAttemptHTTP2: true,
	}
	defer tr.CloseIdleConnections()
	cl := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	var out []*dnswire.Msg
	for _, qt := range qtypes {
		q, err := dnswire.BuildQuery(0, name, qt, dnswire.ClassIN) // ID 0 (RFC 8484 §4.1)
		if err != nil {
			return nil, err
		}
		m, err := dohPost(ctx, cl, u, q)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, certErr(host, err)
		}
		out = append(out, m)
	}
	return out, nil
}

func dohPost(ctx context.Context, cl *http.Client, u string, q []byte) (*dnswire.Msg, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(q))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := cl.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/dns-message") {
		return nil, fmt.Errorf("answer is %q, not application/dns-message", trunc(ct, 40))
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 65535))
	if err != nil {
		return nil, err
	}
	m, err := dnswire.ParseMsg(b)
	switch {
	case err != nil:
		return nil, err
	case m.ID != 0 || !m.QR:
		return nil, errors.New("dns: reply does not match the query")
	}
	return m, nil
}
