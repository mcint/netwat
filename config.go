package main

// Layered settings (docs/specs/cli.md § Configuration layers):
// built-in < config file < env (NETCHECK_<KEY>) < flag. Every layer can turn a
// setting on or off; an empty env var counts as unset.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

var builtinSettings = map[string]string{
	"log":      "on",
	"profile":  "quick",
	"hints":    "on",
	"order":    "phase",
	"color":    "auto",
	"focus":    "",
	"iface":    "",
	"escalate": "off",
	"quiet":    "off",
}

type Settings struct {
	layers   [4]map[string]string // built-in, config, env, flag
	Profiles map[string]json.RawMessage
	Path     string
}

var layerNames = [4]string{"built-in", "config", "env", "flag"}

func configPath() string {
	base := os.Getenv("XDG_CONFIG_HOME")
	if base == "" {
		h, _ := os.UserHomeDir()
		base = filepath.Join(h, ".config")
	}
	return filepath.Join(base, "netcheck", "config.json")
}

func loadSettings(path string, getenv func(string) string) (*Settings, error) {
	s := &Settings{Path: path}
	s.layers[0] = builtinSettings
	s.layers[1], s.layers[2], s.layers[3] = map[string]string{}, map[string]string{}, map[string]string{}

	b, err := os.ReadFile(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return s, err
	default:
		var raw map[string]json.RawMessage
		if err := json.Unmarshal(b, &raw); err != nil {
			return s, fmt.Errorf("%s: %w", path, err)
		}
		for k, v := range raw {
			if k == "profiles" {
				if err := json.Unmarshal(v, &s.Profiles); err != nil {
					return s, fmt.Errorf("%s: profiles: %w", path, err)
				}
				continue
			}
			var x any
			_ = json.Unmarshal(v, &x)
			switch t := x.(type) {
			case bool:
				s.layers[1][k] = map[bool]string{true: "on", false: "off"}[t]
			case nil:
			default:
				s.layers[1][k] = fmt.Sprint(t)
			}
		}
	}
	for k := range builtinSettings {
		if v := getenv("NETCHECK_" + strings.ToUpper(k)); v != "" {
			s.layers[2][k] = v
		}
	}
	return s, nil
}

func (s *Settings) SetFlag(key, val string) { s.layers[3][key] = val }

// Str returns the effective value and the layer that set it.
func (s *Settings) Str(key string) (string, string) {
	for i := len(s.layers) - 1; i >= 0; i-- {
		if v, ok := s.layers[i][key]; ok {
			return v, layerNames[i]
		}
	}
	return "", "unset"
}

func (s *Settings) Bool(key string) (bool, string) {
	v, src := s.Str(key)
	b, _ := parseBool(v)
	return b, src
}

// Sources lists key=value (layer) for -vv.
func (s *Settings) Sources() []string {
	var out []string
	for _, k := range []string{"profile", "order", "log", "hints", "quiet", "color", "focus", "iface", "escalate"} {
		v, src := s.Str(k)
		out = append(out, fmt.Sprintf("%s=%s (%s)", k, orDash(v), src))
	}
	return out
}

// effectiveHints: quiet hides hints as a personal default, but an explicit
// hints setting at the same or a higher layer wins (-q --hints shows them).
func effectiveHints(s *Settings) bool {
	hints, hsrc := s.Bool("hints")
	quiet, qsrc := s.Bool("quiet")
	if quiet && layerRank(qsrc) > layerRank(hsrc) {
		return false
	}
	if quiet && hsrc == "built-in" {
		return false
	}
	return hints
}

func layerRank(src string) int {
	for i, n := range layerNames {
		if n == src {
			return i
		}
	}
	return -1
}

func parseBool(v string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "on", "yes", "true", "y", "t":
		return true, true
	case "0", "off", "no", "false", "n", "f":
		return false, true
	}
	return false, false
}
