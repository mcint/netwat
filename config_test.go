package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSettingsLayers(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.json")
	if err := os.WriteFile(cfg, []byte(`{"log": false, "profile": "all", "hints": "off",
		"profiles": {"mine": {"reach": ["9.9.9.9"]}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{"NETCHECK_LOG": "1", "NETCHECK_HINTS": ""}
	getenv := func(k string) string { return env[k] }

	s, err := loadSettings(cfg, getenv)
	if err != nil {
		t.Fatal(err)
	}
	// builtin log=on, config off, env on -> on (env)
	if v, src := s.Bool("log"); !v || src != "env" {
		t.Errorf("log = %v from %s, want true from env", v, src)
	}
	// builtin profile quick, config all -> all (config)
	if v, src := s.Str("profile"); v != "all" || src != "config" {
		t.Errorf("profile = %q from %s", v, src)
	}
	// empty env var does not count as set; config "off" wins
	if v, src := s.Bool("hints"); v || src != "config" {
		t.Errorf("hints = %v from %s, want false from config", v, src)
	}
	// flag beats env, in the off direction too
	s.SetFlag("log", "false")
	if v, src := s.Bool("log"); v || src != "flag" {
		t.Errorf("log after --no-log = %v from %s", v, src)
	}
	// untouched key -> builtin
	if v, src := s.Str("order"); v != "phase" || src != "built-in" {
		t.Errorf("order = %q from %s", v, src)
	}
	if _, ok := s.Profiles["mine"]; !ok {
		t.Errorf("profiles not loaded: %v", s.Profiles)
	}
}

func TestSettingsMissingConfig(t *testing.T) {
	s, err := loadSettings(filepath.Join(t.TempDir(), "nope.json"), func(string) string { return "" })
	if err != nil {
		t.Fatalf("missing config must not error: %v", err)
	}
	if v, src := s.Bool("log"); !v || src != "built-in" {
		t.Errorf("log = %v from %s", v, src)
	}
}

func TestParseBool(t *testing.T) {
	for in, want := range map[string]bool{"1": true, "on": true, "yes": true, "true": true,
		"0": false, "off": false, "no": false, "false": false} {
		if got, ok := parseBool(in); !ok || got != want {
			t.Errorf("parseBool(%q) = %v,%v", in, got, ok)
		}
	}
	if _, ok := parseBool("maybe"); ok {
		t.Error("parseBool(maybe) should fail")
	}
}

func noEnv(string) string { return "" }

func TestSettingsCheck(t *testing.T) {
	load := func(cfg string, env map[string]string) (*Settings, error) {
		t.Helper()
		p := filepath.Join(t.TempDir(), "config.json")
		if err := os.WriteFile(p, []byte(cfg), 0o600); err != nil {
			t.Fatal(err)
		}
		s, err := loadSettings(p, func(k string) string { return env[k] })
		if err != nil {
			t.Fatal(err)
		}
		return s, s.check()
	}
	s, err := load(`{"timeout":"500ms","family":6,"name":["a.example","b.example"],"tcp":true,"where":false,"verbose":2,"log":null,"tiemout":"1s"}`,
		map[string]string{"NETCHECK_SERVER": "192.0.2.1, 192.0.2.2", "NETCHECK_WHERE": "NEW"})
	if err != nil {
		t.Fatal(err)
	}
	for k, want := range map[string]string{"timeout": "500ms", "family": "v6", "tcp": "on", "where": "new", "verbose": "2", "log": "on"} {
		if got, _ := s.Str(k); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
	if got := strings.Join(s.List("name"), "|") + " " + strings.Join(s.List("server"), "|"); got != "a.example|b.example 192.0.2.1|192.0.2.2" {
		t.Errorf("lists: %s", got)
	}
	if strings.Join(s.Unknown, " ") != "tiemout" {
		t.Errorf("a misspelt key must be reported: %v", s.Unknown)
	}
	// unreadable values are errors that name their layer, not silent defaults
	for env, val := range map[string]string{"NETCHECK_LOG": "maybe", "NETCHECK_TIMEOUT": "2", "NETCHECK_WHERE": "sometimes",
		"NETCHECK_VERBOSE": "9", "NETCHECK_FAMILY": "ipx", "NETCHECK_ORDER": "random", "NETCHECK_FOCUS": "bogus"} {
		if _, err := load(`{}`, map[string]string{env: val}); err == nil || !strings.Contains(err.Error(), env) {
			t.Errorf("%s=%s: err %v", env, val, err)
		}
	}
	for _, x := range settingTable { // every default must be valid in its own table
		if c, err := x.canon(x.Default); err != nil || c != x.Default {
			t.Errorf("default %s=%q: %q %v", x.Key, x.Default, c, err)
		}
	}
}

func TestConfigCmd(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "config.json")
	run := func(args ...string) (string, int) {
		var b bytes.Buffer
		return b.String(), func() int { c := configCmd(&b, args, path, noEnv); return c }()
	}
	out := func(args ...string) string {
		t.Helper()
		var b bytes.Buffer
		if code := configCmd(&b, args, path, noEnv); code != 0 {
			t.Fatalf("config %v: exit %d: %s", args, code, b.String())
		}
		return b.String()
	}
	if s := out(); !strings.Contains(s, "where") || !strings.Contains(s, "built-in") {
		t.Errorf("list:\n%s", s)
	}
	out("set", "where", "never")
	if got := out("get", "where"); got != "never\n" {
		t.Errorf("get = %q", got)
	}
	if err := os.WriteFile(path, []byte(`{"where":"never","profiles":{"ts":{"extends":"quick"}},"mine":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	out("set", "profile", "ts")
	out("set", "name", "a.example,b.example")
	out("set", "quiet", "yes")
	out("unset", "where")
	b, _ := os.ReadFile(path)
	for _, want := range []string{`"extends": "quick"`, `"mine": 1`, `"quiet": true`, `"a.example"`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("file lost or mis-wrote %s:\n%s", want, b)
		}
	}
	if got := out("get", "where"); got != "auto\n" {
		t.Errorf("unset falls back: %q", got)
	}
	if s := out(); !strings.Contains(s, "unknown in the file, ignored: mine") {
		t.Errorf("unknown keys:\n%s", s)
	}
	for _, bad := range [][]string{{"set", "where", "sometimes"}, {"set", "nope", "1"}, {"set", "profile", "missing"}, {"set", "log"}, {"bogus"}} {
		if _, code := run(bad...); code != 3 {
			t.Errorf("config %v: exit %d, want 3", bad, code)
		}
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(after, b) {
		t.Error("a refused set must not touch the file")
	}
}
