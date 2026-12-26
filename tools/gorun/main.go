// gorun packs netcheck into one executable Go file (docs/specs/cli.md
// § Single-file distribution). Run from the repo root:
//
//	go run ./tools/gorun              # writes dist/netcheck.go
//	go run ./tools/gorun -o FILE -rev REV
//
// The result is launcher.go.txt plus every source file as a readable string.
package main

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"flag"
	"fmt"
	"go/format"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

//go:embed launcher.go.txt
var launcher string

func main() {
	out := flag.String("o", filepath.Join("dist", "netcheck.go"), "output file")
	rev := flag.String("rev", "", "revision to stamp (default: git describe)")
	flag.Parse()
	if *rev == "" {
		b, _ := exec.Command("git", "describe", "--always", "--dirty=.dirty", "--exclude=*").Output()
		*rev = strings.TrimSpace(string(b))
	}
	src, n, err := pack(".", *rev)
	if err == nil {
		err = os.MkdirAll(filepath.Dir(*out), 0o755)
	}
	if err == nil {
		err = os.WriteFile(*out, src, 0o755)
	}
	if err == nil {
		err = os.Chmod(*out, 0o755) // also when it already existed
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "gorun pack:", err)
		os.Exit(1)
	}
	fmt.Printf("%s: %d files, %d KB, rev %s\n", *out, n, len(src)/1024, *rev)
}

var (
	goLine  = regexp.MustCompile(`(?m)^go [0-9.]+$`)
	modLine = regexp.MustCompile(`(?m)^module \S+$`)
)

// pack returns the bundle for the module at dir and how many files it holds.
func pack(dir, rev string) ([]byte, int, error) {
	files := map[string]string{}
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if top, _, _ := strings.Cut(rel, "/"); top != "." && top != "cmd" && top != "internal" {
				return filepath.SkipDir
			}
			return nil
		}
		// store_modernc.go is left out: without it the module has no dependencies
		if rel == "internal/store/store_modernc.go" || !(strings.HasSuffix(rel, ".go") || strings.Contains(rel, "/testdata/")) {
			return nil
		}
		b, err := os.ReadFile(p)
		files[rel] = string(b)
		return err
	})
	if err != nil {
		return nil, 0, err
	}
	mod, err := os.ReadFile(filepath.Join(dir, "go.mod"))
	if err != nil {
		return nil, 0, err
	}
	goVer, modVer := goLine.FindString(string(mod)), modLine.FindString(string(mod))
	if files["cmd/netcheck/main.go"] == "" || goVer == "" || modVer == "" {
		return nil, 0, fmt.Errorf("%s is not the netcheck source tree", dir)
	}
	files["go.mod"] = modVer + "\n\n" + goVer + "\n"

	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	h := sha256.New()
	fmt.Fprintf(h, "%q", rev)
	var body bytes.Buffer
	for _, n := range names {
		fmt.Fprintf(h, "%q%q", n, files[n])
		fmt.Fprintf(&body, "\n// ======== %s ========\n\tfiles[%q] = %s\n", n, n, literal(files[n]))
	}
	src := strings.NewReplacer(
		"@GOVER@", goVer,
		"@REV@", strconv.Quote(rev),
		"@HASH@", fmt.Sprintf("%x", h.Sum(nil))[:16],
		"//@FILES@", body.String(),
	).Replace(launcher)
	if _, err := format.Source([]byte(src)); err != nil {
		return nil, 0, fmt.Errorf("bundle does not parse: %w", err)
	}
	return []byte(src), len(files), nil
}

// literal keeps the source readable: a raw string with backquotes spliced in.
// Raw strings drop \r and cannot hold invalid text, so those are quoted.
func literal(s string) string {
	if strings.ContainsAny(s, "\r\x00\ufeff") || !utf8.ValidString(s) {
		return strconv.Quote(s)
	}
	return "`" + strings.ReplaceAll(s, "`", "` + \"`\" + `") + "`"
}
