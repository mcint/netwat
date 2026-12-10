package main

// Captive-portal endpoints (docs/specs/cli.md § Selection, Captive portal).
// One runs by default: the platform's own, since probing another OS's
// endpoint stands out. Others are opt-in via a profile or filter.

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type captiveEP struct {
	name string
	url  string
	code int    // expected status
	body string // expected body substring ("" = status only)
}

var captiveEndpoints = map[string]captiveEP{
	"apple":   {"apple", "http://captive.apple.com/hotspot-detect.html", 200, "Success"},
	"firefox": {"firefox", "http://detectportal.firefox.com/canonical.html", 200, "success"},
	"gnome":   {"gnome", "http://nmcheck.gnome.org/check_network_status.txt", 200, "NetworkManager is online"},
	"kde":     {"kde", "http://networkcheck.kde.org/", 200, "OK"},
	"ubuntu":  {"ubuntu", "http://connectivity-check.ubuntu.com/", 204, ""},
	"fedora":  {"fedora", "http://fedoraproject.org/static/hotspot.txt", 200, "OK"},
	"arch":    {"arch", "http://ping.archlinux.org/nm-check.txt", 200, "NetworkManager is online"},
	"android": {"android", "http://connectivitycheck.gstatic.com/generate_204", 204, ""},
	"windows": {"windows", "http://www.msftconnecttest.com/connecttest.txt", 200, "Microsoft Connect Test"},
}

func captiveNames() string {
	var ns []string
	for n := range captiveEndpoints {
		ns = append(ns, n)
	}
	sort.Strings(ns)
	return strings.Join(ns, ", ")
}

// captiveDefault picks the platform's own endpoint. On Linux: NetworkManager's
// configured [connectivity] uri when it matches a known endpoint, else the
// os-release ID, else gnome. read is os.ReadFile unless a test injects one.
func captiveDefault(goos string, read func(string) ([]byte, error)) string {
	if read == nil {
		read = os.ReadFile
	}
	switch goos {
	case "darwin", "ios":
		return "apple"
	case "windows":
		return "windows"
	case "android":
		return "android"
	case "linux":
	default:
		return "firefox" // BSDs and others: a browser-native check is the common case
	}
	confs := []string{"/etc/NetworkManager/NetworkManager.conf"}
	if more, _ := filepath.Glob("/etc/NetworkManager/conf.d/*.conf"); len(more) > 0 {
		confs = append(confs, more...)
	}
	for _, c := range confs {
		if uri := nmConnectivityURI(read, c); uri != "" {
			for _, ep := range captiveEndpoints {
				if strings.EqualFold(ep.url, uri) || strings.HasPrefix(uri, strings.TrimSuffix(ep.url, "/")) {
					return ep.name
				}
			}
		}
	}
	if b, err := read("/etc/os-release"); err == nil {
		sc := bufio.NewScanner(bytes.NewReader(b))
		for sc.Scan() {
			if k, v, ok := strings.Cut(sc.Text(), "="); ok && k == "ID" {
				switch id := strings.Trim(v, `"'`); id {
				case "ubuntu", "fedora", "arch":
					return id
				}
			}
		}
	}
	return "gnome"
}

func nmConnectivityURI(read func(string) ([]byte, error), path string) string {
	b, err := read(path)
	if err != nil {
		return ""
	}
	in := false
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, "[") {
			in = l == "[connectivity]"
			continue
		}
		if k, v, ok := strings.Cut(l, "="); in && ok && strings.TrimSpace(k) == "uri" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func (r *Runner) captiveProbe(ctx context.Context, ep captiveEP) {
	cl := &http.Client{
		Timeout:   r.o.Timeout,
		Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	x := Result{Section: "reach", Kind: "captive", Class: ep.name, Name: "captive " + ep.name, Target: ep.url, Provider: ep.name}
	x.Cmd = "curl -sv " + ep.url
	req, _ := http.NewRequestWithContext(ctx, "GET", ep.url, nil)
	t0 := time.Now()
	resp, err := cl.Do(req)
	if err != nil {
		x.Status, x.Detail = Fail, "probe failed: "+shortErr(ctx, err)
		if noRoute(err) {
			x.Status, x.Detail = Skip, "no route"
		}
		r.emit(x)
		return
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
	x.MS = ms(time.Since(t0))
	if resp.StatusCode == ep.code && (ep.body == "" || strings.Contains(string(body), ep.body)) {
		x.Status, x.Detail = OK, fmt.Sprintf("none (%s answered as expected)", ep.name)
	} else {
		x.Status = Warn
		x.Detail = fmt.Sprintf("intercepted: HTTP %d", resp.StatusCode)
		if loc := resp.Header.Get("Location"); loc != "" {
			x.Detail += " → " + loc
		}
	}
	r.emit(x)
}
