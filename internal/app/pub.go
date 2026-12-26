package app

// pub: the public address as seen from outside, per family. DNS-based methods
// are a single UDP query each (no TLS); profile all adds an HTTPS echo as a
// cross-check. Within a family, methods that disagree are a warning: a proxy,
// a split path, or a resolver rewriting answers.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/mcint/netcheck/internal/dnswire"
)

type pubMethod struct {
	name, fam     string
	server        string // DNS server, or the URL for https
	qname         string
	qtype, qclass uint16
	query, cmd    string // human-readable query; deeper-inspection hint
	https         bool
}

func dnsMethod(name, fam, server, qname string, qtype, qclass uint16) pubMethod {
	t := map[uint16]string{dnswire.TypeA: "A", dnswire.TypeAAAA: "AAAA", dnswire.TypeTXT: "TXT"}[qtype]
	c := map[uint16]string{dnswire.ClassIN: "", dnswire.ClassCH: " CH"}[qclass]
	return pubMethod{name: name, fam: fam, server: server, qname: qname, qtype: qtype, qclass: qclass,
		query: t + c + " " + qname,
		cmd:   fmt.Sprintf("dig +short %s%s %s @%s", t, c, qname, server)}
}

func httpsMethod(fam, url string) pubMethod {
	return pubMethod{name: "https", fam: fam, server: url, https: true, query: "GET " + url,
		cmd: "curl -" + fam + "s " + url}
}

// pubMethods: quick (and any named profile) = cloudflare per family;
// all = every method, plus the HTTPS cross-check. Ordered v4 first.
func pubMethods(profile string, no4, no6 bool) []pubMethod {
	var ms []pubMethod
	if !no4 {
		ms = append(ms, dnsMethod("cloudflare", "4", "1.1.1.1", "whoami.cloudflare", dnswire.TypeTXT, dnswire.ClassCH))
		if profile == "all" {
			ms = append(ms,
				dnsMethod("opendns", "4", "208.67.222.222", "myip.opendns.com", dnswire.TypeA, dnswire.ClassIN),
				dnsMethod("google", "4", "216.239.32.10", "o-o.myaddr.l.google.com", dnswire.TypeTXT, dnswire.ClassIN), // ns1.google.com
				httpsMethod("4", "https://api.ipify.org"))
		}
	}
	if no6 {
		return ms
	}
	ms = append(ms, dnsMethod("cloudflare", "6", "2606:4700:4700::1111", "whoami.cloudflare", dnswire.TypeTXT, dnswire.ClassCH))
	if profile == "all" {
		ms = append(ms,
			dnsMethod("opendns", "6", "2620:119:35::35", "myip.opendns.com", dnswire.TypeAAAA, dnswire.ClassIN),
			httpsMethod("6", "https://api6.ipify.org"))
	}
	return ms
}

type pubAns struct {
	m   pubMethod
	ip  string
	err error
	ms  float64
}

// pubProvider: the filter word for a method (the HTTPS echo is ipify's).
func pubProvider(m pubMethod) string {
	if m.https {
		return "ipify"
	}
	return m.name
}

func pubAttrs(m pubMethod) probeAttrs {
	a := probeAttrs{provider: pubProvider(m), fam: m.fam}
	if !m.https {
		a.target = m.server
	}
	return a
}

// pubPlan: the profile's methods, plus every method of a pulled provider
// (pub:opendns runs OpenDNS under quick), then Opts.want.
func pubPlan(o *Opts) []pubMethod {
	ms := pubMethods(o.Profile, o.No4, o.No6)
	if pulled := o.pulled("pub"); len(pulled) > 0 {
		have := map[string]bool{}
		for _, m := range ms {
			have[m.name+m.fam] = true
		}
		for _, m := range pubMethods("all", o.No4, o.No6) {
			if pulled[pubProvider(m)] && !have[m.name+m.fam] {
				ms = append(ms, m)
			}
		}
	}
	var out []pubMethod
	for _, m := range ms {
		if o.want("pub", pubAttrs(m)) {
			out = append(out, m)
		}
	}
	return out
}

func (r *Runner) pub(ctx context.Context) {
	ms := pubPlan(r.o)
	if len(ms) == 0 {
		return
	}
	r.spawnIn("pub", func() {
		as := make([]pubAns, len(ms))
		var wg sync.WaitGroup
		for i, m := range ms {
			wg.Add(1)
			go func() { defer wg.Done(); as[i] = pubProbe(ctx, m, r.o.Timeout) }()
		}
		wg.Wait()
		for _, x := range judgePub(as, r.o.V) {
			r.emit(x)
		}
	})
}

func pubProbe(ctx context.Context, m pubMethod, cap time.Duration) pubAns {
	cctx, cancel := context.WithTimeout(ctx, cap)
	defer cancel()
	a := pubAns{m: m}
	t0 := time.Now()
	if m.https {
		a.ip, a.err = httpsEcho(cctx, m.fam, m.server)
	} else {
		var msg *dnswire.Msg
		msg, a.err = dnswire.Exchange(cctx, m.server, m.qname, m.qtype, m.qclass)
		switch {
		case a.err != nil:
		case msg.RCode != 0:
			a.err = errors.New(dnswire.RCodeName(msg.RCode))
		default:
			if a.ip = msg.FirstIP(); a.ip == "" {
				a.err = errors.New("no address in answer")
			}
		}
	}
	if a.err != nil && cctx.Err() != nil {
		a.err = context.DeadlineExceeded
	}
	a.ms = ms(time.Since(t0))
	return a
}

func httpsEcho(ctx context.Context, fam, url string) (string, error) {
	network := "tcp" + fam
	d := &net.Dialer{}
	cl := &http.Client{Transport: &http.Transport{
		Proxy:             nil,
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return d.DialContext(ctx, network, addr)
		},
	}}
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return "", err
	}
	resp, err := cl.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(string(body)))
	if err != nil {
		return "", errors.New("not an address in reply")
	}
	return ip.Unmap().String(), nil
}

// noRoute: the family has no path here (no address, no route), which is a
// property of the network, not a failure of the method.
func noRoute(err error) bool {
	if err == nil {
		return false
	}
	for _, e := range []error{syscall.EHOSTUNREACH, syscall.ENETUNREACH, syscall.EADDRNOTAVAIL, syscall.EAFNOSUPPORT} {
		if errors.Is(err, e) {
			return true
		}
	}
	s := strings.ToLower(err.Error()) // ping6 says "No route to host"
	for _, p := range []string{"no route to host", "network is unreachable", "can't assign requested address", "address family not supported"} {
		if strings.Contains(s, p) {
			return true
		}
	}
	return false
}

// judgePub turns answers into rows, family by family: every method in a
// family without a route collapses to one Skip row; answers that differ from
// the family's plurality are Warn (all of them when the plurality is tied).
func judgePub(as []pubAns, v int) []Result {
	var fams []string
	by := map[string][]pubAns{}
	for _, a := range as {
		if _, ok := by[a.m.fam]; !ok {
			fams = append(fams, a.m.fam)
		}
		by[a.m.fam] = append(by[a.m.fam], a)
	}
	var out []Result
	for _, fam := range fams {
		group := by[fam]
		allNoRoute := true
		for _, a := range group {
			allNoRoute = allNoRoute && noRoute(a.err)
		}
		if allNoRoute {
			out = append(out, Result{Section: "pub", Kind: "dns", Fam: fam, Name: "v" + fam,
				Status: Skip, Detail: "no IPv" + fam + " route", Cmd: group[0].m.cmd, Provider: pubProvider(group[0].m)})
			continue
		}
		count := map[string]int{}
		for _, a := range group {
			if a.err == nil {
				count[a.ip]++
			}
		}
		top, topN, tied := "", 0, false
		for _, a := range group { // method order breaks nothing: ties warn everyone
			if a.err != nil || a.ip == top {
				continue
			}
			switch n := count[a.ip]; {
			case n > topN:
				top, topN, tied = a.ip, n, false
			case n == topN:
				tied = true
			}
		}
		for _, a := range group {
			x := Result{Section: "pub", Kind: "dns", Class: a.m.name, Fam: fam,
				Name: "v" + fam + " " + a.m.name, Target: a.m.server, Cmd: a.m.cmd, Provider: pubProvider(a.m)}
			if a.m.https {
				x.Kind = "https"
			}
			switch {
			case a.err == nil:
				x.Status, x.Detail, x.MS = OK, a.ip, a.ms
				if len(count) > 1 && (tied || a.ip != top) {
					x.Status = Warn
					x.Detail = a.ip + " ≠ " + others(count, a.ip) + " — proxy or split path?"
				}
			case noRoute(a.err):
				x.Status, x.Detail = Skip, "no IPv"+fam+" route"
			case errors.Is(a.err, context.DeadlineExceeded):
				x.Status, x.Detail = Fail, "timeout"
			default:
				x.Status, x.Detail = Fail, shortErr(context.Background(), a.err)
			}
			if v >= 1 && a.m.https {
				x.Detail += "  (" + a.m.query + ")"
			} else if v >= 1 {
				x.Detail += "  (" + a.m.query + " @" + a.m.server + ")"
			}
			out = append(out, x)
		}
	}
	return out
}

func others(count map[string]int, ip string) string {
	var s []string
	for k := range count {
		if k != ip {
			s = append(s, k)
		}
	}
	sort.Strings(s)
	return strings.Join(s, ", ")
}
