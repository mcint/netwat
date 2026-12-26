package app

// `netcheck oui [path | update | clear]`: manage the OUI vendor database.
// Never logged. `update` is the only fetch netcheck makes outside a check;
// a check run only ever reads what is already on disk.

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/mcint/netcheck/internal/oui"
)

// ouiURL is Wireshark's generated manuf; a var so tests can serve their own.
var ouiURL = "https://www.wireshark.org/download/automated/data/manuf"

const (
	ouiMinEntries = 10000    // a real manuf has ~50k; fewer means an error page
	ouiMaxBytes   = 64 << 20 // the real file is ~3MB
	ouiTimeout    = 30 * time.Second
	ouiMinAge     = 7 * 24 * time.Hour // the publisher's "no more than weekly"
)

type ouiEnv struct {
	getenv func(string) string
	home   string
}

func runOUI(args []string) int {
	home, _ := os.UserHomeDir()
	return ouiCmd(args, os.Stdout, ouiEnv{getenv: os.Getenv, home: home})
}

func ouiCmd(args []string, w io.Writer, env ouiEnv) int {
	sub := "path"
	if len(args) > 0 {
		sub = args[0]
	}
	force := len(args) == 2 && sub == "update" && (args[1] == "--force" || args[1] == "-force")
	if len(args) > 1 && !force {
		sub = "" // no other flags or extra arguments
	}
	cache := oui.CachePath(env.getenv, env.home)
	switch sub {
	case "path":
		return ouiPathCmd(w, env)
	case "update":
		// The manuf publisher asks for at most weekly downloads.
		if fi, err := os.Stat(cache); err == nil && !force && time.Since(fi.ModTime()) < ouiMinAge {
			fmt.Fprintf(w, "cache is %s old (%s); refreshed at most weekly — use update --force\n",
				ageString(time.Since(fi.ModTime())), cache)
			return 0
		}
		n, err := ouiUpdate(cache)
		if err != nil {
			fmt.Fprintln(w, "netcheck oui update:", err)
			return 2
		}
		fmt.Fprintf(w, "%d entries → %s\n", n, cache)
		if p := oui.Find(oui.Paths(env.getenv, env.home)); p != cache {
			fmt.Fprintf(w, "note: %s takes precedence over the cache\n", p)
		}
		return 0
	case "clear":
		err := os.Remove(cache)
		switch {
		case err == nil:
			fmt.Fprintln(w, "removed", cache)
		case errors.Is(err, os.ErrNotExist):
			fmt.Fprintln(w, "no cache at", cache)
		default:
			fmt.Fprintln(w, "netcheck oui clear:", err)
			return 2
		}
		return 0
	}
	fmt.Fprintln(w, "usage: netcheck oui [path | update [--force] | clear]")
	return 3
}

// ouiPathCmd: the database in use, its age and size; or none, and where we looked.
func ouiPathCmd(w io.Writer, env ouiEnv) int {
	cands := oui.Paths(env.getenv, env.home)
	p := oui.Find(cands)
	if p == "" {
		fmt.Fprintln(w, "none; searched, first found wins:")
		if env.getenv("NETCHECK_OUI") == "" {
			fmt.Fprintln(w, "  $NETCHECK_OUI (unset)")
		}
		for _, c := range cands {
			fmt.Fprintln(w, "  "+c)
		}
		fmt.Fprintln(w, "fetch one: netcheck oui update")
		return 1
	}
	f, err := os.Open(p)
	if err != nil {
		fmt.Fprintln(w, "netcheck oui:", err)
		return 2
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		fmt.Fprintln(w, "netcheck oui:", err)
		return 2
	}
	fmt.Fprintf(w, "%s  (age %s, %d entries)\n", p, ageString(time.Since(fi.ModTime())), oui.Count(f))
	return 0
}

// ouiUpdate fetches ouiURL with one GET and swaps it into place atomically,
// only if it parses to more than ouiMinEntries entries.
func ouiUpdate(dst string) (int, error) {
	c := &http.Client{Timeout: ouiTimeout}
	resp, err := c.Get(ouiURL)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("GET %s: %s", ouiURL, resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, ouiMaxBytes+1))
	if err != nil {
		return 0, err
	}
	if len(body) > ouiMaxBytes {
		return 0, fmt.Errorf("GET %s: larger than %d MiB", ouiURL, ouiMaxBytes>>20)
	}
	n := oui.Count(bytes.NewReader(body))
	if n <= ouiMinEntries {
		return n, fmt.Errorf("GET %s: only %d entries (want more than %d); cache left as it was", ouiURL, n, ouiMinEntries)
	}
	if err := writeAtomic(dst, body); err != nil {
		return n, err
	}
	return n, nil
}

// writeAtomic: a temp file in the same directory, then rename over dst.
func writeAtomic(dst string, b []byte) error {
	dir := filepath.Dir(dst)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, "."+filepath.Base(dst)+".*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp) // a no-op once renamed
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, dst)
}

// ageString: a coarse age, "just now", "5m", "3h", "2d".
func ageString(d time.Duration) string {
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d/time.Minute))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh", int(d/time.Hour))
	}
	return fmt.Sprintf("%dd", int(d/(24*time.Hour)))
}
