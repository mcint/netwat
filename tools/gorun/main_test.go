package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestLiteralRoundTrips(t *testing.T) {
	for _, s := range []string{"plain\n", "a `raw` string", "`", "crlf\r\n", "nul\x00", "\xff bad utf8", "\ufeffbom", `\n stays`} {
		src := "package main\nimport \"os\"\nfunc main() { os.Stdout.WriteString(" + literal(s) + ") }\n"
		p := filepath.Join(t.TempDir(), "x.go")
		if err := os.WriteFile(p, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command("go", "run", p).Output()
		if err != nil || string(out) != s {
			t.Errorf("%q came back as %q (%v)", s, out, err)
		}
	}
}

// The bundle runs as a script, with and without gorun, and passes netcheck's
// exit codes through. It must work far from the repo, its go.mod and its cache.
func TestBundleRuns(t *testing.T) {
	if testing.Short() {
		t.Skip("compiles the bundle")
	}
	src, n, err := pack(filepath.Join("..", ".."), "testrev")
	if err != nil {
		t.Fatal(err)
	}
	if n < 40 || !strings.Contains(string(src), `files["internal/app/place_test.go"]`) || strings.Contains(string(src), `files["internal/store/store_modernc.go"]`) {
		t.Fatalf("unexpected contents (%d files)", n)
	}
	dir := t.TempDir()
	script := filepath.Join(dir, "netcheck.go")
	if err := os.WriteFile(script, src, 0o755); err != nil {
		t.Fatal(err)
	}
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Fatal(err)
	}
	gocache, _ := exec.Command("go", "env", "GOCACHE").Output()
	paths := map[string]string{"plain go": filepath.Dir(goBin) + ":/usr/bin:/bin"}
	if g, err := exec.LookPath("gorun"); err == nil {
		paths["gorun"] = filepath.Dir(g) + ":" + paths["plain go"]
	}
	for name, path := range paths {
		home := t.TempDir()
		run := func(args ...string) (string, int) {
			c := exec.Command("/bin/sh", append([]string{script}, args...)...)
			c.Dir = dir
			c.Env = []string{"HOME=" + home, "PATH=" + path, "GOCACHE=" + strings.TrimSpace(string(gocache)),
				"GOFLAGS=-mod=mod", "GOPROXY=off", "TMPDIR=" + home} // offline, with a hostile GOFLAGS
			out, err := c.CombinedOutput()
			var ee *exec.ExitError
			if err != nil && !errors.As(err, &ee) {
				t.Fatal(err)
			}
			return string(out), c.ProcessState.ExitCode()
		}
		if out, code := run("version"); code != 0 || !strings.Contains(out, "+testrev") {
			t.Errorf("%s: version exit %d: %s", name, code, out)
		}
		if out, code := run("dns:bogus"); code != 3 || strings.Contains(out, "building") {
			t.Errorf("%s: second run should be cached and exit 3, got %d: %s", name, code, out)
		}
		if out, code := run("--self-test", "-run", "TestIDLadder|TestExamples$", "-v"); code != 0 || !strings.Contains(out, "PASS: TestExamples") {
			t.Errorf("%s: self-test exit %d: %s", name, code, out)
		}
		if out, _ := run("help"); strings.Contains(out, "self-test") {
			t.Errorf("%s: --self-test should stay out of help", name)
		}
	}
}
