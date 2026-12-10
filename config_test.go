package main

import (
	"os"
	"path/filepath"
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
