package app

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mcint/netcheck/internal/oui"
)

// bigManuf: n synthetic manuf lines, enough to pass the update sanity check.
func bigManuf(n int) string {
	var b bytes.Buffer
	b.WriteString("# synthetic\n")
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, "%02X:%02X:%02X\tV%d\tVendor %d\n", (i>>16)&0xfc, (i>>8)&0xff, i&0xff, i, i)
	}
	return b.String()
}

func withOUIServer(t *testing.T, body string, code int) *int {
	t.Helper()
	hits := new(int)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*hits++
		if r.Method != http.MethodGet {
			t.Errorf("method %s", r.Method)
		}
		w.WriteHeader(code)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	old := ouiURL
	t.Cleanup(func() { ouiURL = old })
	ouiURL = srv.URL + "/manuf"
	return hits
}

func TestOUIUpdateAtomic(t *testing.T) {
	dir := t.TempDir()
	fakeOUIRoots(t, dir)
	env := ouiEnv{getenv: envMap(map[string]string{"XDG_CACHE_HOME": filepath.Join(dir, "cache")}), home: filepath.Join(dir, "home")}
	cache := filepath.Join(dir, "cache", "netcheck", "manuf")
	hits := withOUIServer(t, bigManuf(ouiMinEntries+1), http.StatusOK)

	var out bytes.Buffer
	if rc := ouiCmd([]string{"update"}, &out, env); rc != 0 {
		t.Fatalf("rc %d: %s", rc, out.String())
	}
	if *hits != 1 {
		t.Errorf("%d GETs", *hits)
	}
	if !strings.Contains(out.String(), fmt.Sprint(ouiMinEntries+1)) || !strings.Contains(out.String(), cache) {
		t.Errorf("output %q", out.String())
	}
	b, err := os.ReadFile(cache)
	if err != nil || oui.Count(bytes.NewReader(b)) != ouiMinEntries+1 {
		t.Fatalf("cache: %v", err)
	}
	if ents, _ := os.ReadDir(filepath.Dir(cache)); len(ents) != 1 {
		t.Errorf("leftover temp files: %v", ents)
	}

	// a small or broken body must leave the good cache alone
	for name, tc := range map[string]struct {
		body string
		code int
	}{
		"too few": {bigManuf(ouiMinEntries), http.StatusOK},
		"html":    {"<html>maintenance</html>", http.StatusOK},
		"404":     {bigManuf(ouiMinEntries + 5), http.StatusNotFound},
	} {
		withOUIServer(t, tc.body, tc.code)
		out.Reset()
		if rc := ouiCmd([]string{"update", "--force"}, &out, env); rc == 0 {
			t.Errorf("%s: rc 0: %s", name, out.String())
		}
		if b2, _ := os.ReadFile(cache); !bytes.Equal(b, b2) {
			t.Errorf("%s: cache replaced", name)
		}
		if ents, _ := os.ReadDir(filepath.Dir(cache)); len(ents) != 1 {
			t.Errorf("%s: leftover temp files: %v", name, ents)
		}
	}
}

// The manuf publisher asks for at most weekly downloads: a fresh cache is kept
// unless --force; a week-old one is refreshed.
func TestOUIUpdateWeeklyGuard(t *testing.T) {
	dir := t.TempDir()
	fakeOUIRoots(t, dir)
	env := ouiEnv{getenv: envMap(map[string]string{"XDG_CACHE_HOME": filepath.Join(dir, "cache")}), home: filepath.Join(dir, "home")}
	cache := filepath.Join(dir, "cache", "netcheck", "manuf")
	hits := withOUIServer(t, bigManuf(ouiMinEntries+1), http.StatusOK)
	var out bytes.Buffer
	if rc := ouiCmd([]string{"update"}, &out, env); rc != 0 || *hits != 1 {
		t.Fatalf("first update rc %d hits %d: %s", rc, *hits, out.String())
	}
	out.Reset()
	if rc := ouiCmd([]string{"update"}, &out, env); rc != 0 || *hits != 1 || !strings.Contains(out.String(), "--force") {
		t.Errorf("fresh cache: rc %d hits %d out %q (want no GET and a --force hint)", rc, *hits, out.String())
	}
	if rc := ouiCmd([]string{"update", "--force"}, &out, env); rc != 0 || *hits != 2 {
		t.Errorf("--force: rc %d hits %d", rc, *hits)
	}
	old := time.Now().Add(-8 * 24 * time.Hour)
	if err := os.Chtimes(cache, old, old); err != nil {
		t.Fatal(err)
	}
	if rc := ouiCmd([]string{"update"}, &out, env); rc != 0 || *hits != 3 {
		t.Errorf("week-old cache: rc %d hits %d", rc, *hits)
	}
}

func TestOUIPathAndClear(t *testing.T) {
	dir := t.TempDir()
	fakeOUIRoots(t, dir)
	env := ouiEnv{getenv: envMap(nil), home: filepath.Join(dir, "home")}
	cache := filepath.Join(dir, "home", ".cache", "netcheck", "manuf")

	var out bytes.Buffer
	if rc := ouiCmd(nil, &out, env); rc != 1 || !strings.HasPrefix(out.String(), "none") ||
		!strings.Contains(out.String(), cache) || !strings.Contains(out.String(), "netcheck oui update") {
		t.Errorf("none: rc %d %q", rc, out.String())
	}
	if err := os.MkdirAll(filepath.Dir(cache), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cache, []byte(wiresharkManuf), 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if rc := ouiCmd([]string{"path"}, &out, env); rc != 0 || !strings.HasPrefix(out.String(), cache) || !strings.Contains(out.String(), "8 entries") {
		t.Errorf("path: rc %d %q", rc, out.String())
	}
	out.Reset()
	if rc := ouiCmd([]string{"clear"}, &out, env); rc != 0 {
		t.Errorf("clear: rc %d %q", rc, out.String())
	}
	if _, err := os.Stat(cache); !os.IsNotExist(err) {
		t.Errorf("cache still there: %v", err)
	}
	out.Reset()
	if rc := ouiCmd([]string{"clear"}, &out, env); rc != 0 {
		t.Errorf("clear twice: rc %d %q", rc, out.String())
	}
	out.Reset()
	if rc := ouiCmd([]string{"bogus"}, &out, env); rc != 3 {
		t.Errorf("bogus: rc %d", rc)
	}
}

func TestAgeString(t *testing.T) {
	for d, want := range map[string]string{"30s": "just now", "5m": "5m", "3h": "3h", "50h": "2d", "1000h": "41d"} {
		dur, _ := time.ParseDuration(d)
		if got := ageString(dur); got != want {
			t.Errorf("%s: %q, want %q", d, got, want)
		}
	}
}
