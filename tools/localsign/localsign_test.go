//go:build darwin

package localsign

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Runs localsign.sh against a throwaway keychain with HOME redirected, so the
// real keychains and search list are never touched. The keychain is created
// open, so nothing prompts.
func TestLocalsign(t *testing.T) {
	home, _ := filepath.EvalSymlinks(t.TempDir())
	for _, d := range []string{"Library/Preferences", "Library/Keychains"} {
		if err := os.MkdirAll(filepath.Join(home, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	kc := filepath.Join(home, "sign test.keychain-db") // a space, on purpose
	mine := filepath.Join(home, "mine.keychain-db")
	env := append(os.Environ(), "HOME="+home, "CFFIXED_USER_HOME="+home, "LOCALSIGN_KEYCHAIN="+kc)
	run := func(name string, args ...string) (string, error) {
		c := exec.Command(name, args...)
		c.Env = env
		out, err := c.CombinedOutput()
		return string(out), err
	}
	must := func(name string, args ...string) string {
		t.Helper()
		out, err := run(name, args...)
		if err != nil {
			t.Fatalf("%s %v: %v\n%s", name, args, err, out)
		}
		return out
	}
	for _, k := range []string{kc, mine} {
		must("security", "create-keychain", "-p", "x", k)
		defer run("security", "delete-keychain", k)
	}
	must("security", "unlock-keychain", "-p", "x", kc)
	must("security", "list-keychains", "-d", "user", "-s", mine)

	must("./localsign.sh", "new", "app-one")
	must("./localsign.sh", "new", "app-two")
	if out, err := run("./localsign.sh", "new", "app-one"); err == nil || !strings.Contains(out, "already") {
		t.Errorf("a second certificate for one app: %v %s", err, out)
	}
	if out := must("./localsign.sh", "list"); strings.Count(out, "app-") != 2 {
		t.Errorf("list:\n%s", out)
	}

	// key attribute 0x10 is "extractable"; dump-keychain without -d never prompts
	if out := must("security", "dump-keychain", kc); strings.Count(out, "0x00000010 <uint32>=0x00000000") != 2 {
		t.Error("both private keys must be non-extractable")
	}

	bin := filepath.Join(home, "tool")
	signed := func(app, src string) string { // returns the requirement macOS ties permissions to
		t.Helper()
		b, err := os.ReadFile(src)
		if err != nil {
			t.Fatal(err)
		}
		os.Remove(bin)
		if err := os.WriteFile(bin, b, 0o755); err != nil {
			t.Fatal(err)
		}
		must("./localsign.sh", "sign", app, bin, "-i", "local.test.tool")
		out := must("codesign", "-d", "-r-", bin)
		return out[strings.Index(out, "designated"):]
	}
	one := signed("app-one", "/bin/echo")
	if !strings.Contains(one, "certificate leaf") {
		t.Errorf("requirement: %s", one)
	}
	if rebuilt := signed("app-one", "/bin/cat"); rebuilt != one {
		t.Errorf("identity must survive a rebuild:\n%s%s", one, rebuilt)
	}
	if two := signed("app-two", "/bin/echo"); two == one {
		t.Error("each app needs its own identity")
	}
	if _, err := run("./localsign.sh", "sign", "nobody", bin); err == nil {
		t.Error("signing as an unknown app must fail")
	}
	if out := must("security", "list-keychains", "-d", "user"); strings.Contains(out, "sign test") || !strings.Contains(out, mine) {
		t.Errorf("search list not restored:\n%s", out)
	}
}
